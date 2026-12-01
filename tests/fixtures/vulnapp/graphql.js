// Intentionally vulnerable sample for taintwise tests. Do not deploy.
const { ApolloServer } = require("@apollo/server");
const server = new ApolloServer({ typeDefs, resolvers, introspection: true });

async function productBySlug(client, req) {
  return client.request(`query { product(slug: "${req.query.slug}") { name price } }`);
}

function resetLink(req, token) {
  const resetUrl = `https://${req.headers.host}/reset?token=${token}`;
  console.log("login attempt", req.body.username, req.body.password);
  return resetUrl;
}

async function verify(token, header) {
  const key = await importJWK(header.jwk);
  return jwtVerify(token, key);
}
