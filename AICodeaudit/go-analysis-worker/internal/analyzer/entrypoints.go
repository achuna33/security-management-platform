package analyzer

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 非 Web 入口的"形参即污点源"识别（gRPC servicer / GraphQL resolver）：
//   - gRPC servicer 方法的 request 形参（接收者类型嵌入 Unimplemented/UnsafeXxxServer，
//     或类型经 RegisterXxxServer/RegisterXxxHandler 注册）；
//   - gqlgen resolver 方法（接收者类型名以 resolver 结尾）的非 ctx 形参；
//   - graphql-go resolver 闭包的 graphql.ResolveParams 形参。
//
// 说明：rpcSourceIndicators / mqSourceIndicators / scheduledSourceIndicators 只参与
// isSourceCall 命中后的 sourceKind 分档（调用文本子串），本身不产生污点源；入口源的
// 产生在这里以"形参种子"实现——分析函数时把 origin 直接写进形参位，走统一的
// access-path 传播与 sink 判定管线。websocket 读取与 ctx.Value 为调用文本/类型
// 形态的源，走 isSourceCall 指示器（webSourceIndicators / contextValueCall）。

// indexEntryParamSources 预扫函数表，登记入口形参源（fnID -> paramIndex -> origin）。
func (s *analysisState) indexEntryParamSources(ctx context.Context, files []*parsedFile) {
	if s.registeredHandlerTypes == nil {
		s.scanRpcRegistrations(ctx, files)
	}
	for _, fn := range s.functions {
		if err := contextError(ctx); err != nil {
			return
		}
		sourceKind := s.entrySourceKind(fn)
		if sourceKind == "" {
			continue
		}
		for index, param := range fn.params {
			// context 参数是传输元数据不是请求载荷，跳过；其余形参按入口语义播种。
			if strings.Contains(fn.paramTypes[param], "context.Context") {
				continue
			}
			if s.entryParamSources[fn.id] == nil {
				s.entryParamSources[fn.id] = make(map[int]sourceOrigin)
			}
			s.entryParamSources[fn.id][index] = s.newEntryParamOrigin(fn, index, sourceKind)
		}
	}
}

// entrySourceKind 函数的入口源档位（空串 = 非入口）。
func (s *analysisState) entrySourceKind(fn *function) string {
	switch {
	case s.isGrpcServicerMethod(fn):
		return sourceKindRpc
	case s.isGraphQLResolverFunction(fn):
		return sourceKindWebRequest
	}
	return ""
}

// isGrpcServicerMethod 接收者类型嵌入 gRPC 生成基类（Unimplemented/UnsafeXxxServer）
// 或经 RegisterXxxServer/RegisterXxxHandler 注册的方法。
func (s *analysisState) isGrpcServicerMethod(fn *function) bool {
	if fn.receiver == "" {
		return false
	}
	base := receiverBaseName(fn.receiver)
	if s.registeredHandlerTypes[base] {
		return true
	}
	if s.typeDecls == nil {
		return false
	}
	embeddings := s.typeDecls.structEmbeddings[fn.packagePath]
	for _, embedded := range embeddings[base] {
		simple := embeddedBaseName(embedded)
		if strings.HasPrefix(simple, "Unimplemented") && strings.HasSuffix(simple, "Server") {
			return true
		}
		if strings.HasPrefix(simple, "Unsafe") && strings.HasSuffix(simple, "Server") {
			return true
		}
	}
	return false
}

// isGraphQLResolverFunction GraphQL resolver 形态：
//   - gqlgen：接收者类型名以 "resolver" 结尾（生成代码固定为 queryResolver/mutationResolver 等）；
//   - graphql-go：任一形参类型为 graphql.ResolveParams（包级闭包 resolver 的唯一标记）。
func (s *analysisState) isGraphQLResolverFunction(fn *function) bool {
	if base := receiverBaseName(fn.receiver); base != "" && strings.HasSuffix(strings.ToLower(base), "resolver") {
		return true
	}
	for _, param := range fn.params {
		if strings.HasSuffix(fn.paramTypes[param], "ResolveParams") {
			return true
		}
	}
	return false
}

// scanRpcRegistrations 全文件扫描 gRPC 注册调用（RegisterXxxServer/RegisterXxxHandler），
// 记录被注册的接收者类型简单名（pb.RegisterItemServer(srv, &ItemServer{}) → "ItemServer"）。
// 注册调用两种形态都识别：包限定（pb.RegisterXxxServer）与同包裸调用（RegisterXxxServer）。
func (s *analysisState) scanRpcRegistrations(ctx context.Context, files []*parsedFile) {
	s.registeredHandlerTypes = make(map[string]bool)
	for _, parsed := range files {
		if err := contextError(ctx); err != nil {
			return
		}
		ast.Inspect(parsed.ast, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			var name string
			switch fun := unwrapCallFun(call).(type) {
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			case *ast.Ident:
				name = fun.Name
			default:
				return true
			}
			if !strings.HasPrefix(name, "Register") ||
				!(strings.HasSuffix(name, "Server") || strings.HasSuffix(name, "Handler")) {
				return true
			}
			for _, arg := range call.Args {
				if unary, ok := arg.(*ast.UnaryExpr); ok && unary.Op == token.AND {
					if composite, ok := unary.X.(*ast.CompositeLit); ok {
						if base := typeBaseName(composite.Type); base != "" {
							s.registeredHandlerTypes[base] = true
						}
					}
				}
			}
			return true
		})
	}
}

// embeddedBaseName 嵌入类型显示名的基础段（`*pb.UnimplementedX` → "UnimplementedX"，
// `pb.UnimplementedX` → "UnimplementedX"）。
func embeddedBaseName(embedded string) string {
	base := strings.TrimPrefix(embedded, "*")
	if index := strings.LastIndex(base, "."); index >= 0 {
		base = base[index+1:]
	}
	return base
}

// newEntryParamOrigin 入口形参源 origin（TAINT_SOURCE 证据步，随 access-path 传播继承）。
func (s *analysisState) newEntryParamOrigin(fn *function, index int, sourceKind string) sourceOrigin {
	line := fn.startLine
	variable := fn.params[index]
	if variable == "" {
		variable = fmt.Sprintf("arg%d", index)
	}
	origin := sourceOrigin{
		file: fn.file, line: line,
		method: fn.name, logicalID: fn.id,
		variable: variable, role: "SOURCE",
		sourceKind: sourceKind,
		entryNode:  compactOriginEntry(fn),
		evidence: []model.EvidenceStep{{
			Sequence: 1, Kind: "TAINT_SOURCE", Role: "SOURCE",
			File: fn.file, Line: line, MethodName: fn.name,
			MethodSignature: fn.signature, LogicalID: fn.id,
			Variable: variable, TaintState: "TAINTED",
			Description: "入口/Source: 非 Web 入口（" + sourceKind + "）形参承载不可信输入进入数据流。",
			Attributes: map[string]any{
				"sourceKind":       sourceKind,
				"sourceProvenance": "BUILTIN_CATALOG",
			},
		}},
	}
	origins := newOriginSet()
	origins[chainDedupKey(origin)] = origin
	return origin
}
