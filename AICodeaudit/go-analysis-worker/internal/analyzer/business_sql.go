package analyzer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const sqlResourceAdapter = "go-database-sql/1"

type sqlExtractionBudget struct {
	ctx       context.Context
	remaining int
	exhausted bool
}

func (budget *sqlExtractionBudget) consume(work int) bool {
	if budget.ctx.Err() != nil || work > budget.remaining {
		budget.exhausted = true
		return false
	}
	budget.remaining -= work
	return true
}

var sqlTablePattern = regexp.MustCompile(`(?is)^\s*(?:select\s+[^;]+?\s+from\s+|insert\s+into\s+|update\s+|delete\s+from\s+)([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)?)(?:\s|\(|$)`)
var sqlComplexPattern = regexp.MustCompile(`(?i)\b(join|union|intersect|except|with|select|from|using)\b`)

func (s *analysisState) sqlResourceFacts(ctx context.Context, files []*parsedFile) map[string]any {
	return s.sqlResourceFactsWithBudget(ctx, files, 2000000)
}

func (s *analysisState) sqlResourceFactsWithBudget(ctx context.Context, files []*parsedFile, workLimit int) map[string]any {
	budget := &sqlExtractionBudget{ctx: ctx, remaining: workLimit}
	resources := make([]map[string]any, 0)
	operations := make([]map[string]any, 0)
	debts := map[string]bool{"SQL_CONNECTION_INSTANCE_KEY_POLICY_AND_EXECUTION_UNRESOLVED": true}
	resourceIDs := map[string]bool{}
	fieldFiles := map[*ast.Field]*parsedFile{}
	types := map[string][]*ast.StructType{}
	fields := map[*ast.StructType]map[string][]*ast.Field{}
	sources := map[ast.Node]map[string]any{}
	source := func(file *parsedFile, node ast.Node, kind string) map[string]any {
		if cached := sources[node]; cached != nil {
			return cached
		}
		if !budget.consume(s.fset.Position(node.Pos()).Column + s.fset.Position(node.End()).Column) {
			return nil
		}
		result := s.sqlSource(file, node, kind)
		sources[node] = result
		return result
	}
	for _, file := range files {
		if !budget.consume(1) {
			break
		}
		for _, declaration := range file.ast.Decls {
			if !budget.consume(1) {
				break
			}
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, spec := range general.Specs {
				if !budget.consume(1) {
					break
				}
				typed, ok := spec.(*ast.TypeSpec)
				if !ok || typed.Assign.IsValid() {
					continue
				}
				structure, ok := typed.Type.(*ast.StructType)
				if !ok {
					continue
				}
				key := file.path[:strings.LastIndex(file.path, "/")+1] + file.packageName + ":" + typed.Name.Name
				types[key] = append(types[key], structure)
				fields[structure] = map[string][]*ast.Field{}
				for _, field := range structure.Fields.List {
					if !budget.consume(1 + len(field.Names)) {
						break
					}
					fieldFiles[field] = file
					for _, name := range field.Names {
						fields[structure][name.Name] = append(fields[structure][name.Name], field)
					}
				}
			}
		}
	}
	for _, function := range s.functions {
		if !budget.consume(1) {
			break
		}
		if function.synthetic || function.decl == nil || function.decl.Body == nil || function.parsedFile == nil {
			continue
		}
		file := function.parsedFile
		stableFields := map[string]bool{}
		ast.Inspect(function.decl.Body, func(node ast.Node) bool {
			if !budget.consume(1) {
				return false
			}
			if _, closure := node.(*ast.FuncLit); closure {
				debts["SQL_CLOSURE_BODY_NOT_ATTRIBUTED"] = true
				return false
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			queryIndex := 0
			switch selector.Sel.Name {
			case "Query", "QueryRow", "Exec":
			case "QueryContext", "QueryRowContext", "ExecContext":
				queryIndex = 1
			default:
				return true
			}
			access, ok := selector.X.(*ast.SelectorExpr)
			if !ok {
				debts["SQL_RECEIVER_SHAPE_UNRESOLVED"] = true
				return true
			}
			receiver, ok := access.X.(*ast.Ident)
			if !ok || function.receiverVar == "" || receiver.Name != function.receiverVar {
				debts["SQL_RECEIVER_BINDING_UNRESOLVED"] = true
				return true
			}
			var receiverType string
			if function.decl.Recv != nil && len(function.decl.Recv.List) == 1 {
				expression := function.decl.Recv.List[0].Type
				if pointer, ok := expression.(*ast.StarExpr); ok {
					expression = pointer.X
				}
				if identifier, ok := expression.(*ast.Ident); ok {
					receiverType = identifier.Name
				}
			}
			key := file.path[:strings.LastIndex(file.path, "/")+1] + file.packageName + ":" + receiverType
			if len(types[key]) != 1 {
				debts["SQL_RECEIVER_TYPE_UNRESOLVED"] = true
				return true
			}
			candidates := fields[types[key][0]][access.Sel.Name]
			if len(candidates) != 1 {
				debts["SQL_FIELD_UNRESOLVED"] = true
				return true
			}
			selected := candidates[0]
			pointer, ok := selected.Type.(*ast.StarExpr)
			if !ok {
				debts["SQL_FIELD_TYPE_UNRESOLVED"] = true
				return true
			}
			typed, ok := pointer.X.(*ast.SelectorExpr)
			if !ok {
				debts["SQL_FIELD_TYPE_UNRESOLVED"] = true
				return true
			}
			alias, ok := typed.X.(*ast.Ident)
			fieldFile := fieldFiles[selected]
			if !ok || fieldFile.imports[alias.Name] != "database/sql" || typed.Sel.Name != "DB" && typed.Sel.Name != "Tx" {
				debts["SQL_FIELD_NOT_DATABASE_SQL"] = true
				return true
			}
			stable, checked := stableFields[access.Sel.Name]
			if !checked {
				stable = sqlReceiverStable(function.decl, receiver.Name, access.Sel.Name, receiver.Obj, budget)
				stableFields[access.Sel.Name] = stable
			}
			if !stable {
				debts["SQL_RECEIVER_WRITE_OR_SHADOW_UNRESOLVED"] = true
				return true
			}
			if len(call.Args) <= queryIndex || len(call.Args) > 18 {
				debts["SQL_ARGUMENT_LIMIT_OR_MISSING"] = true
				return true
			}
			literal, ok := call.Args[queryIndex].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				debts["SQL_DYNAMIC_QUERY_UNRESOLVED"] = true
				return true
			}
			query, err := strconv.Unquote(literal.Value)
			if err != nil || len(query) > 8192 {
				debts["SQL_LITERAL_LIMIT_OR_INVALID"] = true
				return true
			}
			trimmed := strings.TrimSpace(query)
			match := sqlTablePattern.FindStringSubmatchIndex(trimmed)
			if match == nil || strings.ContainsAny(trimmed, ";`\"#,") || strings.Contains(trimmed, "--") || strings.Contains(trimmed, "/*") {
				debts["SQL_TABLE_SYNTAX_UNRESOLVED"] = true
				return true
			}
			if sqlComplexPattern.MatchString(trimmed[match[1]:]) {
				debts["SQL_MULTITABLE_OR_SUBQUERY_UNRESOLVED"] = true
				return true
			}
			table := trimmed[match[2]:match[3]]
			if len(table) > 256 || len(receiverType) > 256 || len(access.Sel.Name) > 256 || len(function.name) > 256 || len(function.id) > 2048 || len(file.path) > 1024 || len(fieldFile.path) > 1024 {
				debts["SQL_IDENTITY_OR_SOURCE_LENGTH_LIMIT"] = true
				return true
			}
			kind := "READ"
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "insert") || strings.HasPrefix(lower, "update") {
				kind = "WRITE"
			}
			if strings.HasPrefix(lower, "delete") {
				kind = "DELETE"
			}
			fieldSource := source(fieldFile, selected, "Field")
			callSource := source(file, call, "CallExpr")
			methodSource := source(file, function.decl, "FuncDecl")
			querySource := source(file, literal, "BasicLit")
			if fieldSource == nil || callSource == nil || methodSource == nil || querySource == nil {
				return false
			}
			identity := fmt.Sprintf("go-sql:%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%s:%d:%d:%s", sqlResourceAdapter, fieldFile.path, receiverType, access.Sel.Name, fieldSource["byteStart"], fieldSource["byteEndExclusive"], table))))
			if len(operations) >= 10000 || !resourceIDs[identity] && len(resources) >= 4096 {
				debts["SQL_FACT_LIMIT"] = true
				return true
			}
			if !resourceIDs[identity] {
				resourceIDs[identity] = true
				resources = append(resources, map[string]any{"resourceId": identity, "tableCandidate": table, "receiverType": receiverType, "fieldName": access.Sel.Name, "receiverSource": fieldSource})
			}
			operations = append(operations, map[string]any{"operationId": fmt.Sprintf("go-sql-op:%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%s", sqlResourceAdapter, file.path, callSource["byteStart"], identity)))),
				"resourceId": identity, "methodName": function.name, "methodLine": function.startLine, "methodRef": function.id,
				"kind": kind, "api": selector.Sel.Name, "source": callSource, "methodSource": methodSource, "querySource": querySource,
				"relationship": "WORKER_REPORTED_SQL_RESOURCE_CANDIDATE"})
			return true
		})
	}
	if ctx.Err() != nil {
		debts["SQL_CONTEXT_CANCELLED"] = true
	} else if budget.exhausted {
		debts["SQL_EXTRACTION_WORK_LIMIT"] = true
	}
	orderedDebts := make([]string, 0, len(debts))
	for reason := range debts {
		orderedDebts = append(orderedDebts, reason)
	}
	sort.Strings(orderedDebts)
	return map[string]any{"schemaVersion": "go-sql-resource-facts/1", "adapterVersion": sqlResourceAdapter, "completeness": "PARTIAL", "resources": resources, "operations": operations, "discoveryDebts": orderedDebts}
}

func sqlReceiverStable(declaration *ast.FuncDecl, receiver, field string, object *ast.Object, budget *sqlExtractionBudget) bool {
	stable := true
	ast.Inspect(declaration.Body, func(node ast.Node) bool {
		if !stable || !budget.consume(1) {
			stable = false
			return false
		}
		if _, closure := node.(*ast.FuncLit); closure {
			return false
		}
		if identifier, ok := node.(*ast.Ident); ok && identifier.Name == receiver && identifier.Obj != object {
			stable = false
			return false
		}
		assignment, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, target := range assignment.Lhs {
			if identifier, ok := target.(*ast.Ident); ok && identifier.Name == receiver {
				stable = false
			}
			if selected, ok := target.(*ast.SelectorExpr); ok {
				if base, ok := selected.X.(*ast.Ident); ok && base.Name == receiver && selected.Sel.Name == field {
					stable = false
				}
			}
		}
		return stable
	})
	return stable
}

func (s *analysisState) sqlSource(file *parsedFile, node ast.Node, kind string) map[string]any {
	start, end := s.fset.Position(node.Pos()).Offset, s.fset.Position(node.End()).Offset
	position := func(offset int) (int, int) {
		position := s.fset.File(node.Pos()).Position(s.fset.File(node.Pos()).Pos(offset))
		last := offset - position.Column + 1
		return position.Line, 1 + len(utf16.Encode([]rune(string(file.data[last:offset]))))
	}
	line, column := position(start)
	endLine, endColumn := position(end)
	return map[string]any{"file": file.path, "sourceSha256": file.sourceSha256, "byteStart": start, "byteEndExclusive": end, "line": line, "column": column, "endLine": endLine, "endColumnExclusive": endColumn, "nodeKind": kind}
}
