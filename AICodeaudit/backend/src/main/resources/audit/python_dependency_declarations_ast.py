import ast
import copy
import json
import sys


VERSION = 'python-source-dependency-declarations/1'
BOUNDARY = 'LEXICAL_SIGNATURE_AND_EAGER_ANNOTATED_HYPOTHESIS_NOT_RUNTIME_EVALUATION_REGISTRATION_SUBJECT_OR_POLICY_PROOF'
HYPOTHESIS = 'EAGER_DEFINITION_TIME_WITHOUT_FUTURE_ONLY_TARGET_RUNTIME_AND_DEFERRED_RESOLUTION_UNRESOLVED'
BASE = __audit_base
Unsupported = BASE['Unsupported']
MISSING = object()


class Declarations(BASE['Initialization']):
    def __init__(self, packet):
        super().__init__(packet)
        self.expected = packet['initialization']
        self.binding_digest = packet['initializationDigest']
        self.declarations = {}
        self.count = 0
        self.future_modules = {filename for filename, module in self.modules.items() if any(
            isinstance(node, ast.ImportFrom) and node.module == '__future__' and any(alias.name == 'annotations' for alias in node.names)
            for node in module['tree'].body)}

    def reference(self, filename, expression, environment):
        self.charge()
        if isinstance(expression, ast.Name):
            return copy.deepcopy(environment.get(expression.id))
        if isinstance(expression, ast.Attribute):
            owner = self.reference(filename, expression.value, environment)
            if owner is None:
                return None
            if owner.get('kind') == 'MODULE':
                return copy.deepcopy(self.environments.get(owner['file'], {}).get(expression.attr))
            return dict(kind='ATTRIBUTE_CANDIDATE', owner=owner, name=expression.attr)
        if isinstance(expression, ast.Constant) and isinstance(expression.value, (str, int, float, bool, type(None))):
            return dict(kind='LITERAL', value=expression.value)
        if isinstance(expression, (ast.Tuple, ast.List)):
            values = [self.reference(filename, item, environment) for item in expression.elts]
            return dict(kind='DECLARATION_LITERAL_SEQUENCE', values=values) if all(value is not None for value in values) else None
        return None

    def external(self, candidate, modules, names):
        if not candidate:
            return False
        if candidate.get('kind') == 'EXTERNAL_SYMBOL':
            return candidate.get('module') in modules and candidate.get('name') in names
        return candidate.get('kind') == 'ATTRIBUTE_CANDIDATE' and candidate.get('name') in names and candidate.get('owner', {}).get('kind') == 'EXTERNAL_MODULE' and candidate['owner'].get('name') in modules

    def dependencies(self, filename, annotation, environment, default):
        if not isinstance(annotation, ast.Subscript) or not self.external(self.reference(filename, annotation.value, environment), {'typing', 'typing_extensions'}, {'Annotated'}):
            return []
        items = annotation.slice.value if type(annotation.slice).__name__ == 'Index' else annotation.slice
        if not isinstance(items, ast.Tuple) or len(items.elts) < 2:
            return [dict(resolution='ANNOTATED_SHAPE_UNRESOLVED', source=self.source(filename, annotation))]
        metadata = items.elts[1:]
        rows = []
        pure_type = all(isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.Tuple, ast.Load, ast.Constant)) for node in ast.walk(items.elts[0]))
        unknown_metadata = False
        for item in metadata:
            callee = self.reference(filename, item.func, environment) if isinstance(item, ast.Call) else None
            if not self.external(callee, {'fastapi', 'fastapi.param_functions'}, {'Depends', 'Security'}):
                unknown_metadata |= not isinstance(item, ast.Constant)
                continue
            arguments = [self.reference(filename, argument, environment) for argument in item.args]
            keywords = {keyword.arg: self.reference(filename, keyword.value, environment) for keyword in item.keywords}
            row = dict(source=self.source(filename, item), callee=callee, arguments=arguments, keywords=keywords,
                       resolution='EAGER_ANNOTATED_STANDARD_API_HYPOTHESIS')
            if not pure_type or any(value is None for value in arguments) or any(value is None for value in keywords.values()) or any(isinstance(argument, ast.Starred) for argument in item.args) or None in keywords:
                row['resolution'] = 'ANNOTATED_ARGUMENT_OR_TYPE_EFFECT_UNRESOLVED'
            if filename in self.future_modules:
                row['resolution'] = 'FUTURE_ANNOTATIONS_DEFERRED_BINDING_UNRESOLVED'
            if default is not None and isinstance(default, ast.Call) and self.external(self.reference(filename, default.func, environment), {'fastapi', 'fastapi.param_functions'}, {'Depends', 'Security'}):
                row['resolution'] = 'ANNOTATED_AND_DEFAULT_DEPENDENCY_CONFLICT'
                row['conflictingDefaultSource'] = self.source(filename, default)
            rows.append(row)
        if len(rows) > 1 or unknown_metadata:
            for row in rows:
                row['resolution'] = 'MULTIPLE_OR_UNKNOWN_ANNOTATED_METADATA_UNRESOLVED'
        if not rows:
            rows.append(dict(source=self.source(filename, annotation), resolution='ANNOTATED_METADATA_OR_ALIAS_UNRESOLVED'))
        return rows

    def statements(self, filename, statements, environment, in_function):
        for node in statements:
            is_function = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not in_function
            previous = environment.get(node.name, MISSING) if is_function else MISSING
            start = len(self.events)
            super().statements(filename, [node], environment, in_function)
            if not is_function:
                continue
            definition = next(event for event in self.events[start:] if event['kind'] == 'FUNCTION_DEFINITION' and event['source'] == self.source(filename, node))
            annotation_environment = dict(environment)
            if previous is MISSING:
                annotation_environment.pop(node.name, None)
            else:
                annotation_environment[node.name] = previous
            positional = list(node.args.posonlyargs) + list(node.args.args)
            defaults = dict(zip([parameter.arg for parameter in positional[len(positional) - len(node.args.defaults):]], node.args.defaults))
            defaults.update({parameter.arg: value for parameter, value in zip(node.args.kwonlyargs, node.args.kw_defaults) if value is not None})
            parameters = []
            for position, parameter in enumerate(positional + list(node.args.kwonlyargs) + ([node.args.vararg] if node.args.vararg else []) + ([node.args.kwarg] if node.args.kwarg else [])):
                default = defaults.get(parameter.arg)
                dependencies = self.dependencies(filename, parameter.annotation, annotation_environment, default) if parameter.annotation else []
                for metadata_index, dependency in enumerate(dependencies):
                    self.count += 1
                    if self.count > 256:
                        raise Unsupported('DECLARATION_DEPENDENCY_COUNT_LIMIT')
                    dependency['declarationId'] = 'annotation:' + str(definition['sequence']) + ':' + str(position) + ':' + str(metadata_index)
                    dependency['parameterName'] = parameter.arg
                    dependency['functionDefinitionSequence'] = definition['sequence']
                    dependency['activationId'] = definition['activationId']
                parameters.append(dict(name=parameter.arg, source=self.source(filename, parameter),
                                       annotationSource=self.source(filename, parameter.annotation) if parameter.annotation else None,
                                       defaultSource=self.source(filename, default) if default else None, dependencies=dependencies))
            record = dict(functionDefinitionSequence=definition['sequence'], source=definition['source'],
                          annotationMode='FUTURE_STRINGIFIED_UNRESOLVED' if filename in self.future_modules else HYPOTHESIS,
                          parameters=parameters, returnAnnotationSource=self.source(filename, node.returns) if node.returns else None)
            root = self.declarations.setdefault(self.root, [])
            if len(root) >= 128:
                raise Unsupported('DECLARATION_FUNCTION_COUNT_LIMIT')
            root.append(record)

    def analyze(self):
        original = super().analyze()
        for key in ('status', 'moduleSources', 'scenarios', 'reasonCodes', 'emptyModuleFiles'):
            if original.get(key) != self.expected.get(key):
                raise Unsupported('DECLARATION_INITIALIZATION_OBSERVATION_MISMATCH')
        registration = []
        for filename, module in sorted(self.modules.items()):
            for node in ast.walk(module['tree']):
                if isinstance(node, ast.Call):
                    for keyword in node.keywords:
                        if keyword.arg == 'dependencies':
                            if len(registration) >= 128:
                                raise Unsupported('DECLARATION_REGISTRATION_COUNT_LIMIT')
                            registration.append(dict(kind='DEPENDENCIES_KEYWORD_SYNTAX_NOT_FRAMEWORK_BINDING',
                                                     source=self.source(filename, node), valueSource=self.source(filename, keyword.value)))
        result = dict(version=VERSION, boundary=BOUNDARY, status='PARTIAL', initializationDigest=self.binding_digest,
                      annotationEvaluationHypothesis=HYPOTHESIS,
                      scenarios=[dict(rootFile=scenario['rootFile'], rootMode=scenario['rootMode'], functions=self.declarations.get(scenario['rootFile'], [])) for scenario in original['scenarios']],
                      registrationDeclarations=registration,
                      reasonCodes=['DECLARATION_DEFERRED_ANNOTATIONS_TARGET_RUNTIME_AND_FRAMEWORK_RESOLUTION_UNRESOLVED',
                                   'DECLARATION_ALIASES_DECORATORS_CONSTRUCTORS_AND_DYNAMIC_SIGNATURES_NOT_COMPLETE',
                                   'DECLARATION_NORMAL_DEFAULT_RETURNS_AND_NO_HIDDEN_ANNOTATION_EFFECTS_ASSUMPTIONS',
                                   'DECLARATION_REGISTRATION_SUBJECT_POLICY_AND_EFFECTIVENESS_UNRESOLVED'])
        if len(json.dumps(result, allow_nan=False).encode('utf-8')) > 131072:
            raise Unsupported('DECLARATION_PRESENTATION_BYTES_LIMIT')
        return result


def analyze(packet):
    try:
        return Declarations(packet).analyze()
    except (Unsupported, SyntaxError, ValueError, TypeError, KeyError, RecursionError) as failure:
        return dict(version=VERSION, boundary=BOUNDARY, status='UNRESOLVED', reasonCode=str(failure))


def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass
    try:
        result = analyze(json.load(sys.stdin))
    except (ValueError, TypeError, KeyError, RecursionError):
        result = dict(version=VERSION, boundary=BOUNDARY, status='UNRESOLVED', reasonCode='DECLARATION_PACKET_INVALID')
    print(json.dumps(result, sort_keys=True, separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    main()
