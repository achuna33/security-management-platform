// 生成样本 node-generate-datasets@v1|graphql/express-graphql-safe-param|safe
const express = require('express');
const { graphqlHTTP } = require('express-graphql');
const sqlDb = require('mysql2');

const root = {
  user: (args) => {
    sqlDb.query('SELECT * FROM users WHERE name=?', [args.name]);
    return 'ok';
  },
};

const app = express();
app.use('/graphql', graphqlHTTP({ rootValue: root }));
