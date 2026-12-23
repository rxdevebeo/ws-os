"""Astro с отрисовкой на сервере."""
from _js import JsApp

LOAD = "const db = () => import(/* @vite-ignore */ process.env.DB_MODULE);\n"


class Recipe(JsApp):
    services = ()
    variants = ("l",)
    public = False
    deps = {"astro": "7.5.3", "@astrojs/node": "11.2.2"}
    scripts = {"build": "astro build"}
    files = {
        "astro.config.mjs": "import node from '@astrojs/node';\nexport default { output: 'server', adapter: node({ mode: 'standalone' }), security: { checkOrigin: false } };\n",
        "src/pages/index.astro": "---\n" + LOAD + "const n = await (await db()).count();\n---\n<html><body><h1>{`notes: ${n}`}</h1></body></html>\n",
        "src/pages/api/notes.js": LOAD + "export const GET = async ({ url }) => Response.json(await (await db()).find(url.searchParams.get('title')));\n"
                                  "export const POST = async ({ request }) => Response.json(await (await db()).add((await request.json()).title));\n",
    }
    command = ("/bin/node", "{HERE}/dist/server/entry.mjs")
