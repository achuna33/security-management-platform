#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
import subprocess
import zipfile


def sources():
    prefix = """import express from 'express';
import { PrismaClient } from '@prisma/client';
const app = express();
const router = express.Router();
const db = new PrismaClient();
function authenticated(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }
async function read(req, res) { return res.json(await db.order.findUnique({ where: { id: req.params.id } })); }
async function write(req, res) { return res.json(await db.order.update({ where: { id: req.params.id, ownerId: req.user.id }, data: { note: req.body.note } })); }
"""
    routes = """router.use(authenticated);
router.get('/:id', read);
router.post('/:id', write);
app.use('/orders', router);
app.use('/public-orders', router);
"""
    return {
        'base': prefix + routes,
        'object-fixed': prefix.replace('where: { id: req.params.id }', 'where: { id: req.params.id, ownerId: req.user.id }') + routes,
        'single': prefix + "app.get('/orders/:id', read);\n",
        'coordinates': '// 中文😀\r\n' + (prefix + routes).replace('\n', '\r\n'),
        'wrong-import': (prefix + routes).replace("from '@prisma/client'", "from 'unrelated-client'"),
        'shadowed': (prefix + routes).replace('read(req, res)', 'read(req, res, db)'),
        'rewritten': prefix + 'db = replacement;\n' + routes,
        'dynamic': prefix + "app.get(dynamicPath, read);\n",
        'middleware-order': prefix + "router.get('/:id', read);\nrouter.use(authenticated);\nrouter.post('/:id', write);\napp.use('/orders', router);\n",
        'spread': prefix.replace('where: { id: req.params.id }', 'where: { id: req.params.id }, ...req.body') + routes,
        'not-awaited': prefix.replace('await db.order', 'db.order') + routes,
        'multiple-clients': prefix.replace('const db = new PrismaClient();', 'const db = new PrismaClient();\nconst other = new PrismaClient();').replace('await db.order.update', 'await other.order.update') + routes,
        'nested-registration': prefix + "if (enabled) { app.get('/orders', read); }\n",
        'commonjs': """const express = require('express');
const { PrismaClient: Client } = require('@prisma/client');
const app = express();
const db = new Client();
app.get('/orders', async (req, res) => { return res.json(await db.order.findMany({where: {tenantId: req.user.tenantId}})); });
""",
    }


def generate(output, node_command):
    worker = Path(__file__).resolve().parents[1] / 'node-analysis-worker/bin/node-analyze'
    output.mkdir(parents=True, exist_ok=False)
    for variant, source in sources().items():
        directory = output / variant
        project = directory / 'project'
        project.mkdir(parents=True)
        filename = 'orders.js' if variant == 'commonjs' else 'orders.ts'
        content = source.encode('utf-8')
        (project / filename).write_bytes(content)
        archive_path = directory / 'source.zip'
        with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as archive:
            info = zipfile.ZipInfo(filename, (2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
        subprocess.run(
            [node_command, str(worker), '--project', str(archive_path), '--output', str(directory / 'facts.json')],
            cwd=worker.parents[2], check=True, encoding='utf-8',
        )
        facts = json.loads((directory / 'facts.json').read_text(encoding='utf-8'))
        business = facts['businessRelationFacts']
        result = {
            'analysisRunId': 'node-authz-' + variant, 'state': 'COMPLETED',
            'engine': 'NODE_SAST', 'facts': facts, 'businessRelationFacts': business,
        }
        (directory / 'worker-result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(variant, 'routes', len(facts['routes']), 'resources', len(business['resources']), 'operations', len(business['operations']))


def main():
    parser = argparse.ArgumentParser(description='Generate source-bound Node authorization fixtures with the actual worker; not a vulnerability oracle.')
    parser.add_argument('--output', required=True, type=Path, help='New output directory; existing directories are never overwritten.')
    parser.add_argument('--node-command', default='node')
    arguments = parser.parse_args()
    try:
        generate(arguments.output.resolve(), arguments.node_command)
    except FileExistsError:
        parser.exit(2, 'Output already exists; choose a new directory to preserve previous evidence.\n')


if __name__ == '__main__':
    main()
