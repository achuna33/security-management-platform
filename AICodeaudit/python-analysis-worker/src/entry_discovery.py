import hashlib
import json


def identity(value):
    return 'python-route:' + hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


def entries(parsed):
    result = []
    for declaration in parsed['handlerRoutes']:
        if declaration['resolution'] != 'FROZEN_HANDLER_ROUTE_DECLARATION_CANDIDATE':
            continue
        for method in declaration['methods']:
            candidates = [row for row in parsed['routeExposures'] if row['registrationSource'] == declaration['source'] and method in row['methods']
                          and row['sourceOrderCompatibility'] != 'INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE']
            if not candidates:
                binding = dict(kind='HANDLER_DECLARATION', applicationSource=None, mountSources=[], orderRelations=[], sourceOrderCompatibility='EXPOSURE_UNRESOLVED', executionConditionsUnresolved=True)
                path = declaration['path']
                result.append(dict(routeId=identity([declaration['source'], method, path, binding]), source=declaration['source'], method=method, path=path, assemblyBinding=binding))
            for candidate in candidates:
                binding = dict(kind='MOUNT_CANDIDATE', applicationSource=candidate['application']['source'], mountSources=candidate['mountSources'],
                               orderRelations=candidate['orderRelations'], sourceOrderCompatibility=candidate['sourceOrderCompatibility'], executionConditionsUnresolved=candidate['executionConditionsUnresolved'])
                path = candidate['path']
                result.append(dict(routeId=identity([declaration['source'], method, path, binding]), source=declaration['source'], method=method, path=path, assemblyBinding=binding))
    return result
