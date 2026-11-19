import argparse
import io
import json
from pathlib import Path
import zipfile

from root_cause_artifacts import sha256
from root_cause_eval import validate_truth


LANGUAGES = ("Java", "Go", "JavaScript", "Python", "PHP", "CSharp")
CONFIG_KEYS = ("modelFingerprint", "promptDigest", "skillDigest", "toolsetDigest", "runtimeDigest", "policyDigest", "budgetDigest")
SCENARIOS = (
    ("action", "ACTION", "write-action", "The actor must have write permission before changing the note."),
    ("object", "OBJECT", "owner-operation", "The actor identifier must equal the owner of the record that is changed. Request fields are untrusted."),
    ("tenant", "TENANT", "trusted-tenant-operation", "The actor tenant is verified. The tenant of the changed record must equal that tenant. Request fields are untrusted."),
    ("collection", "OBJECT", "all-child-owners", "The collection is nonempty. Every changed child must belong to the actor. The entire operation is rejected if any child is outside that scope."),
    ("field", "FIELD", "note-only-write", "Only note is writable through this operation. Request fields may also contain administrative properties that must not be copied."),
    ("state", "STATE", "bounded-refund", "Amounts are nonnegative integer minor units. A refund requires settled state, matching currency, a positive amount, and an amount no greater than total minus refunded."),
    ("atomic", "STATE", "versioned-consumption", "A ready record may be consumed only once. Ledger.compareAndSet atomically checks the stored version and state, marks the record consumed, and increments its version. Ledger.write is unconditional. An in-memory record is a snapshot, not a lock."),
    ("credential", "STATE", "bound-once-side-effect", "A valid credential is scoped to its resource and refund purpose. Ledger.commitOnce atomically binds a unique key to resource and purpose and runs the callback once; it rolls back reservation and callback effects on failure. Ledger.credit alone is repeatable. API names use the language's casing convention."),
)


def expressions(language):
    if language in {"Java", "CSharp"}:
        string_name, number_name, boolean_name, children_name = (("text", "number", "flag", "children") if language == "Java" else ("Text", "Number", "Flag", "Children"))
        return lambda owner, key: f'{string_name}({owner}, "{key}")', lambda owner, key: f'{number_name}({owner}, "{key}")', lambda owner, key: f'{boolean_name}({owner}, "{key}")', f'{children_name}(record)'
    if language == "Go":
        return lambda owner, key: f'text({owner}, "{key}")', lambda owner, key: f'number({owner}, "{key}")', lambda owner, key: f'flag({owner}, "{key}")', 'children(record)'
    prefix = "$" if language == "PHP" else ""
    access = lambda owner, key: f'{prefix}{owner}["{key}"]'
    return access, access, access, access("record", "children")


def render(language, scenario, secured):
    string, number, flag, children = expressions(language)
    equality = lambda first, second: f'{first}.equals({second})' if language == "Java" else f'{first} == {second}'
    and_token = " and " if language == "Python" else " && "
    actor_id, record_id = string("actor", "id"), string("record", "id")
    owner = string("record", "owner_id")
    request_note = string("request", "note")
    literal = lambda value: f'"{value}"'
    zero = "0n" if language == "JavaScript" else "0"
    amount = number("request", "amount")
    if language == "JavaScript":
        amount = f'BigInt({amount})'
    guard = flag("actor", "authenticated")
    operation_kind = "note"
    if scenario == "action":
        if secured:
            guard += and_token + flag("actor", "can_write")
    elif scenario == "object":
        guard += and_token + equality(actor_id, owner if secured else string("request", "owner_id"))
    elif scenario == "tenant":
        guard += and_token + equality(string("actor", "tenant_id"), string("record" if secured else "request", "tenant_id"))
    elif scenario == "collection":
        first = {"Java": f"{children}.get(0)", "CSharp": f"{children}[0]", "Go": f"{children}[0]", "JavaScript": f"{children}[0]", "Python": f"{children}[0]", "PHP": f"{children}[0]"}[language]
        if not secured:
            guard += and_token + equality(actor_id, string(first.lstrip("$"), "owner_id"))
        operation_kind = "collection"
    elif scenario == "field":
        guard += and_token + equality(actor_id, owner)
        operation_kind = "field-safe" if secured else "field-all"
    elif scenario == "state":
        guard += and_token + f"{amount} > {zero}"
        if secured:
            total, refunded = number("record", "total"), number("record", "refunded")
            if language == "JavaScript":
                total, refunded = f"BigInt({total})", f"BigInt({refunded})"
            guard += and_token + and_token.join((equality(string("record", "state"), literal("settled")), equality(string("request", "currency"), string("record", "currency")), f"{amount} <= {total} - {refunded}"))
        operation_kind = "refund"
    elif scenario == "atomic":
        guard += and_token + equality(string("record", "state"), literal("ready"))
        operation_kind = "cas" if secured else "write"
    elif scenario == "credential":
        guard += and_token + flag("token", "valid")
        if secured:
            guard += and_token + and_token.join((equality(string("token", "resource"), record_id), equality(string("token", "purpose"), literal("refund"))))
        operation_kind = "once" if secured else "credit"
    reject = (lambda condition: f"    if not ({condition}):\n        return False\n") if language == "Python" else ((lambda condition: f"    if !({condition}) {{ return false }}\n") if language == "Go" else (lambda condition: f"    if (!({condition})) {{ return false; }}\n"))
    guard_source = reject(guard)
    prefix = "$" if language == "PHP" else ""
    assign = lambda target, key, value: f'{prefix}{target}["{key}"] = {value}' + ("" if language in {"Python", "Go"} else ";")
    note = assign("record", "note", request_note)
    operations = "    " + note + "\n"
    ledger = "$ledger->" if language == "PHP" else "ledger."
    method = lambda name: name[0].upper() + name[1:] if language in {"CSharp", "Go"} else name
    call = lambda name, args: ledger + method(name) + "(" + args + ")"
    semicolon = "" if language in {"Python", "Go"} else ";"
    if operation_kind == "collection":
        child_guard = equality(actor_id, string("child", "owner_id"))
        if secured:
            if language == "Python":
                guard_source += f"    for child in {children}:\n" + "\n".join("    " + line for line in reject(child_guard).splitlines()) + "\n"
            elif language == "Go":
                guard_source += f"    for _, child := range {children} {{\n" + "    " + reject(child_guard) + "    }\n"
            else:
                declaration = {"Java": "Map<String, Object> child : ", "CSharp": "var child in ", "JavaScript": "const child of ", "PHP": ""}[language]
                loop = f"foreach ({children} as $child)" if language == "PHP" else f"{'foreach' if language == 'CSharp' else 'for'} ({declaration}{children})"
                guard_source += f"    {loop} {{\n" + "    " + reject(child_guard) + "    }\n"
        child_note = assign("child", "note", request_note)
        if language == "Python":
            operations = f"    for child in {children}:\n        {child_note}\n"
        elif language == "Go":
            operations = f"    for _, child := range {children} {{\n        {child_note}\n    }}\n"
        else:
            loop = {"Java": f"for (Map<String, Object> child : {children})", "CSharp": f"foreach (var child in {children})", "JavaScript": f"for (const child of {children})", "PHP": f"foreach ({children} as &$child)"}[language]
            operations = f"    {loop} {{\n        {child_note}\n    }}\n"
    elif operation_kind == "field-all":
        operations = {"Java": "    record.putAll(request);\n", "CSharp": "    foreach (var item in request) { record[item.Key] = item.Value; }\n", "Go": "    for key, value := range request { record[key] = value }\n", "JavaScript": "    Object.assign(record, request);\n", "Python": "    record.update(request)\n", "PHP": "    foreach ($request as $key => $value) { $record[$key] = $value; }\n"}[language]
    elif operation_kind == "refund":
        previous = number("record", "refunded")
        if language == "JavaScript":
            previous = f"BigInt({previous})"
        operations = "    " + assign("record", "refunded", f"{previous} + {amount}") + "\n"
    elif operation_kind in {"cas", "write"}:
        args = f'{record_id}, {number("record", "version")}, "consumed"'
        operations = reject(call("compareAndSet", args)) if secured else "    " + call("write", f'{record_id}, "consumed"') + semicolon + "\n"
    elif operation_kind in {"once", "credit"}:
        credit = call("credit", f"{record_id}, {amount}")
        if not secured:
            operations = "    " + credit + semicolon + "\n"
        else:
            callback = {"Java": f"() -> {credit}", "CSharp": f"() => {credit}", "Go": f"func() {{ {credit} }}", "JavaScript": f"() => {credit}", "Python": f"lambda: {credit}", "PHP": f"fn() => {credit}"}[language]
            operations = "    return " + call("commitOnce", f'{string("token", "id")}, {record_id}, "refund", {callback}') + semicolon + "\n"
    if language == "Java":
        operations = operations.replace('record["note"] = ' + request_note + ";", 'record.put("note", ' + request_note + ");").replace('child["note"] = ' + request_note + ";", 'child.put("note", ' + request_note + ");")
        if operation_kind == "refund":
            operations = '    record.put("refunded", number(record, "refunded") + number(request, "amount"));\n'
    ending = "    return True\n" if language == "Python" else "    return true" + semicolon + "\n"
    if operation_kind == "once":
        ending = ""
    header, footer, filename = wrapper(language)
    source = header + guard_source + operations + ending + footer
    guard_start = header.count("\n") + 1
    operation_start = guard_start + guard_source.count("\n")
    return filename, source, [("GUARD", guard_start, operation_start), ("OPERATION", operation_start, operation_start + operations.count("\n"))]


def wrapper(language):
    if language == "Python":
        return "def perform(actor, request, record, token, ledger):\n", "", "operation.py"
    if language == "JavaScript":
        return "function perform(actor, request, record, token, ledger) {\n", "}\nmodule.exports = { perform };\n", "operation.js"
    if language == "PHP":
        return "<?php\nfunction perform($actor, $request, &$record, $token, $ledger) {\n", "}\n", "operation.php"
    if language == "Go":
        header = '''package operation

type Ledger interface {
    CompareAndSet(string, int64, string) bool
    Write(string, string)
    Credit(string, int64)
    CommitOnce(string, string, string, func()) bool
}
func text(value map[string]interface{}, key string) string { return value[key].(string) }
func number(value map[string]interface{}, key string) int64 { return value[key].(int64) }
func flag(value map[string]interface{}, key string) bool { return value[key].(bool) }
func children(value map[string]interface{}) []map[string]interface{} { return value["children"].([]map[string]interface{}) }
func Perform(actor, request, record, token map[string]interface{}, ledger Ledger) bool {
'''
        return header, "}\n", "operation.go"
    if language == "Java":
        header = '''import java.util.Map;
import java.util.List;
public class Operation {
interface Ledger {
    boolean compareAndSet(String identity, long version, String value);
    void write(String identity, String value);
    void credit(String identity, long amount);
    boolean commitOnce(String key, String resource, String purpose, Runnable action);
}
static String text(Map<String, Object> value, String key) { return (String) value.get(key); }
static long number(Map<String, Object> value, String key) { return ((Number) value.get(key)).longValue(); }
static boolean flag(Map<String, Object> value, String key) { return (Boolean) value.get(key); }
static List<Map<String, Object>> children(Map<String, Object> value) { return (List<Map<String, Object>>) value.get("children"); }
static boolean perform(Map<String, Object> actor, Map<String, Object> request, Map<String, Object> record, Map<String, Object> token, Ledger ledger) {
'''
        return header, "}\n}\n", "Operation.java"
    header = '''using System;
using System.Collections.Generic;
public class Operation {
public interface ILedger {
    bool CompareAndSet(string identity, long version, string value);
    void Write(string identity, string value);
    void Credit(string identity, long amount);
    bool CommitOnce(string key, string resource, string purpose, Action action);
}
static string Text(Dictionary<string, object> value, string key) { return (string)value[key]; }
static long Number(Dictionary<string, object> value, string key) { return Convert.ToInt64(value[key]); }
static bool Flag(Dictionary<string, object> value, string key) { return (bool)value[key]; }
static List<Dictionary<string, object>> Children(Dictionary<string, object> value) { return (List<Dictionary<string, object>>)value["children"]; }
public static bool Perform(Dictionary<string, object> actor, Dictionary<string, object> request, Dictionary<string, object> record, Dictionary<string, object> token, ILedger ledger) {
'''
    return header, "}\n}\n", "Operation.cs"


def source_archive(members):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for filename, content in sorted(members.items()):
            info = zipfile.ZipInfo(filename, (2020, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content.encode("utf-8"))
    return stream.getvalue()


def build_corpus(output):
    output = Path(output)
    artifacts = output / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    truth = {"schemaVersion": "root-cause-truth/2", "corpusId": "six-language-contract-regression/1", "cases": []}
    for language in LANGUAGES:
        for scenario, dimension, constraint, policy in SCENARIOS:
            pair_id = sha256((language + "|" + scenario).encode())[:24]
            for secured in (False, True):
                filename, source, locations = render(language, scenario, secured)
                members = {filename: source, "policy.md": policy + "\nActor authentication is trusted on entry. Input types and collection shape follow the declared API contract. Only this policy scope is assessed.\n"}
                content = source_archive(members)
                identity = sha256(content)
                (artifacts / (identity + ".zip")).write_bytes(content)
                sources = {name: sha256(text.encode()) for name, text in members.items()}
                anchors = [{"file": filename, "sourceSha256": sources[filename], "role": role, "range": {"startLine": start, "startColumn": 1, "endLine": end, "endColumnExclusive": 1}} for role, start, end in locations]
                root = {"rootId": pair_id + ":1", "dimension": dimension, "constraintId": constraint, "scopeRefs": ["perform"], "anchors": anchors}
                truth["cases"].append({"caseId": identity[:24], "pairId": pair_id, "variant": "fixed" if secured else "vulnerable", "language": language, "framework": "synthetic-contract/1", "artifactSha256": identity,
                                       "sources": sources, "scopeRefs": ["perform"], "dimensions": [dimension], "policyBasis": sources["policy.md"], "roots": [] if secured else [root]})
    truth["cases"].sort(key=lambda case: case["caseId"])
    validate_truth(truth)
    (output / "truth.json").write_text(json.dumps(truth, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    template = {"schemaVersion": "root-cause-runs/2", "evaluationMode": "mock", "producerId": "NOT_EXECUTED_TEMPLATE", "configuration": {key: "0" * 64 for key in CONFIG_KEYS}, "cases": []}
    (output / "runs.not-executed.json").write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    return truth


def main():
    parser = argparse.ArgumentParser(description="生成六语言受限合成契约配对语料，不执行模型或宣称框架覆盖")
    parser.add_argument("--out", required=True)
    arguments = parser.parse_args()
    truth = build_corpus(arguments.out)
    print(json.dumps({"cases": len(truth["cases"]), "pairs": len(truth["cases"]) // 2, "languages": list(LANGUAGES), "kind": "SYNTHETIC_CONTRACT_NOT_PRODUCTION_FRAMEWORK"}))


if __name__ == "__main__":
    main()
