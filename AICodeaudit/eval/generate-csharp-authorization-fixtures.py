#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import zipfile


def sources():
    context = 'using Microsoft.EntityFrameworkCore;\nusing App.Models;\nnamespace App.Data;\npublic class AppDb : DbContext { public DbSet<Order> Orders { get; set; } }\n'
    entity = 'namespace App.Models;\npublic class Order { public long Id { get; set; } public long TenantId { get; set; } public long OwnerId { get; set; } }\n'
    controller = '''using App.Data;
using App.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
namespace App.Controllers;
[Route("api/[controller]")]
[Route("internal/[controller]")]
[Authorize]
public class OrdersController : ControllerBase {
    private readonly AppDb _db;
    public OrdersController(AppDb db) { _db = db; }
    [HttpGet("{id}")]
    public object Read(long id, long tenant) {
        return _db.Orders.Where(order => order.Id == id).ToListAsync();
    }
    [HttpPost("{id}")]
    public object Write(Order input) {
        _db.Orders.Add(input);
        return _db.SaveChangesAsync();
    }
}
'''
    base = {'Data/AppDb.cs': context, 'Models/Order.cs': entity, 'Controllers/Orders.cs': controller,
            'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n'}

    def variant(**changes):
        return dict(base, **changes)

    return {
        'base': base,
        'object-predicate': variant(**{'Controllers/Orders.cs': controller.replace('order.Id == id', 'order.Id == id && order.OwnerId == tenant')}),
        'single': variant(**{'Controllers/Orders.cs': controller.replace('[Route("internal/[controller]")]\n', '').replace('[HttpPost("{id}")]\n', '')}),
        'coordinates': {path: ('// 中文😀\r\n' + content.replace('return _db', 'var label = "😀"; return _db').replace('\n', '\r\n')) if path.endswith('.cs') else content for path, content in base.items()},
        'wrong-context-import': variant(**{'Data/AppDb.cs': context.replace('Microsoft.EntityFrameworkCore', 'Other.EntityFrameworkCore')}),
        'wrong-mvc-import': variant(**{'Controllers/Orders.cs': controller.replace('Microsoft.AspNetCore.Mvc', 'Other.Mvc')}),
        'dynamic-path': variant(**{'Controllers/Orders.cs': controller.replace('"{id}"', 'PathValue')}),
        'query-alias': variant(**{'Controllers/Orders.cs': controller.replace('return _db.Orders.Where', 'var query = _db.Orders; return query.Where')}),
        'or-predicate': variant(**{'Controllers/Orders.cs': controller.replace('order.Id == id', 'order.Id == id || order.TenantId == tenant')}),
        'filter-bypass': variant(**{'Controllers/Orders.cs': controller.replace('_db.Orders.Where', '_db.Orders.IgnoreQueryFilters().Where')}),
        'ambiguous-context': variant(**{'Data/Duplicate.cs': context}),
        'shadowed-dbset-type': variant(**{'Data/AppDb.cs': context + 'public class DbSet<T> { }\n'}),
        'second-context': variant(**{'Data/OtherDb.cs': context.replace('class AppDb', 'class OtherDb'),
            'Controllers/Orders.cs': controller.replace('private readonly AppDb _db;', 'private readonly AppDb _db; private readonly OtherDb _other;').replace('_db.Orders.Add', '_other.Orders.Add').replace('_db.SaveChangesAsync', '_other.SaveChangesAsync')}),
        'shadowed-receiver': variant(**{'Controllers/Orders.cs': controller.replace('Read(long id, long tenant)', 'Read(long id, long tenant, object _db)')}),
        'nested-operation': variant(**{'Controllers/Orders.cs': controller.replace('return _db.Orders.Where', 'return (() => _db.Orders.Where').replace('.ToListAsync();', '.ToListAsync())();')}),
        'bom-context': variant(**{'Data/AppDb.cs': '\ufeff' + context}),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--worker-dll', required=True, type=Path)
    parser.add_argument('--dotnet', default=shutil.which('dotnet'))
    arguments = parser.parse_args()
    if arguments.output.exists():
        raise SystemExit('Output directory already exists: ' + str(arguments.output))
    if not arguments.worker_dll.is_file() or not arguments.dotnet:
        raise SystemExit('A built native worker DLL and dotnet runtime are required')
    arguments.output.mkdir(parents=True)
    for name, files in sources().items():
        directory = arguments.output / name
        project = directory / 'project'
        for relative, content in files.items():
            path = project / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode('utf-8'))
        with zipfile.ZipFile(directory / 'source.zip', 'w', compression=zipfile.ZIP_STORED) as archive:
            for relative, content in sorted(files.items()):
                entry = zipfile.ZipInfo(relative, date_time=(2026, 11, 18, 0, 0, 0))
                archive.writestr(entry, content.encode('utf-8'))
        raw = directory / 'raw-worker-facts.json'
        subprocess.run([arguments.dotnet, str(arguments.worker_dll.resolve()), 'analyze', '--project', str(project.resolve()), '--output', str(raw.resolve()), '--scan-mode', 'SOURCE'], check=True, capture_output=True, text=True)
        facts = json.loads(raw.read_text())
        facts['project']['root'] = 'project'
        (directory / 'facts.json').write_text(json.dumps(facts, ensure_ascii=False, indent=2) + '\n')
        envelope = {'analysisRunId': 'csharp-authz-' + name, 'state': 'COMPLETED', 'engine': 'CSHARP_SAST', 'facts': facts, 'businessRelationFacts': facts['businessRelationFacts']}
        (directory / 'worker-result.json').write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + '\n')
        business = facts['businessRelationFacts']
        print(name + ' resources=' + str(len(business['resources'])) + ' operations=' + str(len(business['operations'])) + ' routes=' + str(len(business['routes'])))


if __name__ == '__main__':
    main()
