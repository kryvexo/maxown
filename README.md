# MAX OWN on Cloudflare Workers
1. npm i
2. npx wrangler kv namespace create DB   -> copy the id into wrangler.toml
3. npx wrangler secret put JWT_SECRET     (any long random string)
   npx wrangler secret put ADMIN_USER     (owner username)
   npx wrangler secret put ADMIN_PASS     (owner password)
4. npx wrangler deploy
Endpoints: POST /sexycon {user_key|key, serial|device, game}  |  GET /health
