// 生成样本 node-generate-datasets@v1|graphql/apollo-safe-param|safe
const { ApolloServer, gql } = require('apollo-server');
const sqlDb = require('mysql2');

const resolvers = {
  Query: {
    user: (parent, args, context) => {
      sqlDb.query('SELECT * FROM users WHERE name=?', [args.name]);
      return 'ok';
    },
  },
};
