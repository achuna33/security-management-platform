import ast
import re


SCHEMA = 'python-write-bindings/1'
RELATIONSHIP = 'WORKER_REPORTED_FIELD_WRITES_NOT_EFFECTIVE_SQL_TRANSACTION_OR_POLICY_PROOF'
FIELD = re.compile(r'^[A-Za-z_][A-Za-z_0-9]{0,255}$')


def build_write_bindings(api, calls, source, use, charge):
    result = {'schemaVersion': SCHEMA, 'resolution': 'SOURCE_BOUND_WRITE_CANDIDATES',
              'calls': [], 'writes': [], 'reasonCodes': [], 'relationship': RELATIONSHIP}
    reasons = set()
    if api not in {'UPDATE', 'INSERT'}:
        result['resolution'] = 'NOT_A_WRITE_API'
        if calls:
            reasons.add('VALUES_ON_NON_WRITE_API_UNRESOLVED')
    elif not calls:
        reasons.add('WRITE_VALUES_OR_EXECUTION_DEFAULTS_UNRESOLVED')
    if len(calls) > 16:
        reasons.add('WRITE_CALL_LIMIT')
        calls = []
    for call in reversed(calls):
        charge()
        call_index = len(result['calls'])
        arguments = list(call.args) + [keyword.value for keyword in call.keywords]
        if len(arguments) > 128:
            reasons.add('WRITE_ARGUMENT_LIMIT')
            arguments = []
        result['calls'].append({'source': source(call), 'argumentSources': [source(argument) for argument in arguments]})

        def write(name, field, value):
            charge()
            if len(result['writes']) >= 64:
                reasons.add('WRITE_FIELD_LIMIT')
                return
            if not isinstance(name, str) or not FIELD.fullmatch(name):
                reasons.add('WRITE_FIELD_KEY_UNRESOLVED')
                return
            value_index = use(value)
            if value_index is None:
                reasons.add('WRITE_VALUE_USE_LIMIT')
            result['writes'].append({'callIndex': call_index, 'fieldName': name,
                                     'fieldSource': source(field), 'valueSource': source(value),
                                     'valueUseIndex': value_index})

        if not arguments and (call.args or call.keywords):
            continue
        if call.args:
            if len(call.args) != 1 or not isinstance(call.args[0], ast.Dict) or call.keywords:
                reasons.add('POSITIONAL_BULK_OR_MIXED_WRITE_UNRESOLVED')
                continue
            for key, value in zip(call.args[0].keys, call.args[0].values):
                if key is None:
                    reasons.add('WRITE_DICTIONARY_SPREAD_UNRESOLVED')
                elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                    write(key.value, key, value)
                else:
                    reasons.add('WRITE_FIELD_KEY_UNRESOLVED')
        else:
            for keyword in call.keywords:
                if keyword.arg is None:
                    reasons.add('WRITE_KEYWORD_SPREAD_UNRESOLVED')
                else:
                    write(keyword.arg, keyword, keyword.value)
    if api in {'UPDATE', 'INSERT'} and reasons:
        result['resolution'] = 'PARTIAL'
    result['reasonCodes'] = sorted(reasons)
    return result


def write_sources(graph):
    return [call['source'] for call in graph['calls']] + [item for call in graph['calls'] for item in call['argumentSources']] + [item for write in graph['writes'] for item in (write['fieldSource'], write['valueSource'])]
