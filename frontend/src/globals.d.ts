// protocol.ts references Cloudflare Workers types (Env) that the frontend
// tsconfig does not load. These empty interfaces satisfy the checker and
// merge harmlessly if @cloudflare/workers-types is ever added.
interface DurableObjectNamespace {}
interface Fetcher {}
