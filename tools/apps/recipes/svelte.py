"""SvelteKit с adapter-node."""
from _js import JsApp

LOAD = "const db = () => import(/* @vite-ignore */ process.env.DB_MODULE);\n"


class Recipe(JsApp):
    dev = {"@sveltejs/kit": "3.7.0", "@sveltejs/adapter-node": "6.0.8", "@sveltejs/vite-plugin-svelte": "7.4.0", "svelte": "5.63.0", "vite": "8.4.5"}
    scripts = {"build": "vite build"}
    files = {
        "vite.config.js": "import { sveltekit } from '@sveltejs/kit/vite';\nimport adapter from '@sveltejs/adapter-node';\nexport default { plugins: [sveltekit({ adapter: adapter() })] };\n",
        "src/app.html": "<!doctype html><html><head>%sveltekit.head%</head><body><div>%sveltekit.body%</div></body></html>\n",
        "src/routes/+page.server.js": LOAD + "export const load = async () => ({ n: await (await db()).count() });\n",
        "src/routes/+page.svelte": "<script>let { data } = $props();</script>\n<h1>{`notes: ${data.n}`}</h1>\n",
        "src/routes/api/notes/+server.js": "import { json } from '@sveltejs/kit';\n" + LOAD + "export const GET = async ({ url }) => json(await (await db()).find(url.searchParams.get('title')));\n"
                                            "export const POST = async ({ request }) => json(await (await db()).add((await request.json()).title));\n",
    }
    command = ("/bin/node", "{HERE}/build/index.js")
