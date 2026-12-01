// Safe counterpart: nothing here should be reported.
const PRODUCT = "query Product($slug: String!) { product(slug: $slug) { name price } }";

async function productBySlug(client, req) {
  return client.request(PRODUCT, { slug: String(req.query.slug) });
}

function resetLink(token) {
  console.log("password reset requested");
  return `${process.env.APP_BASE_URL}/reset?token=${token}`;
}
