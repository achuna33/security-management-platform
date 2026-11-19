import ast
from collections import Counter
import re


SCHEMA = 'python-value-origins/1'
RELATIONSHIP = 'WORKER_REPORTED_BINDINGS_NOT_IDENTITY_OBJECT_OR_POLICY_PROOF'
IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z_0-9]{0,255}\Z')


def path(node):
    attributes = []
    while isinstance(node, ast.Attribute) and len(attributes) < 16:
        if not IDENTIFIER.fullmatch(node.attr):
            return None
        attributes.insert(0, node.attr)
        node = node.value
    if isinstance(node, ast.Name) and IDENTIFIER.fullmatch(node.id):
        return node.id, attributes
    return None


class ValueOrigins:
    def __init__(self, handler, parameters, source, charge):
        self.parameters = parameters
        self.source = source
        self.charge = charge
        self.writes = Counter()
        self.dynamic = False
        for node in ast.walk(handler):
            charge()
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self.writes[node.id] += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not handler:
                self.writes[node.name] += 1
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    self.writes[alias.asname or alias.name.split('.')[0]] += 1
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.writes[node.name] += 1
            elif type(node).__name__ in {'MatchAs', 'MatchStar', 'MatchMapping'}:
                name = getattr(node, 'name', None) or getattr(node, 'rest', None)
                if name:
                    self.writes[name] += 1
            if isinstance(node, (ast.Global, ast.Nonlocal)) or isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {'exec', 'eval', 'locals', 'globals', 'vars'}:
                self.dynamic = True
        self.assignments = {statement.targets[0].id: statement for statement in handler.body
                            if isinstance(statement, ast.Assign) and len(statement.targets) == 1
                            and isinstance(statement.targets[0], ast.Name)}

    def resolve(self, value):
        result = {'schemaVersion': SCHEMA, 'resolution': 'UNRESOLVED', 'reasonCode': None,
                  'rootName': None, 'accessPath': [], 'parameterName': None,
                  'parameterPath': [], 'bindings': [], 'relationship': RELATIONSHIP}

        def unresolved(reason):
            result['reasonCode'] = reason
            return result, None

        if self.dynamic:
            return unresolved('DYNAMIC_SCOPE_EFFECT_UNRESOLVED')
        current = path(value)
        if current is None:
            return unresolved('VALUE_EXPRESSION_NOT_NAME_ATTRIBUTE_PATH')
        root_name, access_path = current
        parameter_path = list(access_path)
        read_source = self.source(value)
        if read_source['byteEndExclusive'] - read_source['byteStart'] > 8192:
            return unresolved('VALUE_PATH_SOURCE_LIMIT')
        bindings = []
        visited = set()
        while True:
            self.charge()
            name = current[0]
            if name in visited:
                return unresolved('ALIAS_CYCLE')
            visited.add(name)
            if name in self.parameters:
                if self.writes[name]:
                    return unresolved('PARAMETER_VALUE_REASSIGNED')
                result.update({'resolution': 'LOCAL_ALIAS_CHAIN' if bindings else 'PARAMETER_PATH',
                               'rootName': root_name, 'accessPath': access_path, 'parameterName': name,
                               'parameterPath': parameter_path, 'bindings': bindings})
                return result, self.parameters[name]
            if self.writes[name] > 1:
                return unresolved('ALIAS_VALUE_REASSIGNED')
            assignment = self.assignments.get(name)
            if assignment is None:
                return unresolved('LOCAL_DEFINITION_NOT_SUPPORTED' if self.writes[name] else 'NON_PARAMETER_ROOT')
            if len(bindings) >= 16:
                return unresolved('ALIAS_DEPTH_LIMIT')
            declaration_source = self.source(assignment)
            if declaration_source['byteEndExclusive'] - declaration_source['byteStart'] > 8192:
                return unresolved('ALIAS_DECLARATION_SOURCE_LIMIT')
            if declaration_source['byteEndExclusive'] > read_source['byteStart']:
                return unresolved('DEFINITION_NOT_BEFORE_READ')
            incoming = path(assignment.value)
            if incoming is None:
                return unresolved('ALIAS_INPUT_NOT_NAME_ATTRIBUTE_PATH')
            parameter_path = incoming[1] + parameter_path
            if len(parameter_path) > 16:
                return unresolved('ATTRIBUTE_PATH_LIMIT')
            bindings.append({'name': name, 'inputName': incoming[0], 'inputPath': incoming[1],
                             'source': declaration_source, 'targetSource': self.source(assignment.targets[0]),
                             'valueSource': self.source(assignment.value)})
            current = incoming
            read_source = self.source(assignment.value)
