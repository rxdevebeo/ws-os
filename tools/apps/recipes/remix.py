"""React Router (бывший Remix) в режиме каркаса, сервер react-router-serve."""
from _js import JsApp

LOAD = "const db = () => import(/* @vite-ignore */ process.env.DB_MODULE);\n"


class Recipe(JsApp):
    deps = {"react-router": "8.5.5", "@react-router/node": "8.5.5", "@react-router/serve": "8.5.5", "react": "19.3.1", "react-dom": "19.3.1", "isbot": "5.2.6"}
    dev = {"@react-router/dev": "8.5.5", "vite": "8.4.5"}
    scripts = {"build": "react-router build"}
    files = {
        "cwd.mjs": "process.chdir(import.meta.dirname);\n",
        "vite.config.js": "import { reactRouter } from '@react-router/dev/vite';\nexport default { plugins: [reactRouter()] };\n",
        "app/root.jsx": "import { Outlet, Scripts, Links, Meta } from 'react-router';\nexport default function App() { return <html><head><Meta /><Links /></head><body><Outlet /><Scripts /></body></html>; }\n",
        "app/routes.js": "import { index, route } from '@react-router/dev/routes';\nexport default [index('home.jsx'), route('api/notes', 'notes.js')];\n",
        "app/home.jsx": LOAD + "export async function loader() { return { n: await (await db()).count() }; }\nexport default function Home({ loaderData }) { return <h1>{`notes: ${loaderData.n}`}</h1>; }\n",
        "app/notes.js": LOAD + "export async function loader({ request }) { return Response.json(await (await db()).find(new URL(request.url).searchParams.get('title'))); }\n"
                        "export async function action({ request }) { return Response.json(await (await db()).add((await request.json()).title)); }\n",
    }
    # react-router-serve ищет build/client от рабочего каталога, а он у программ — /.
    command = ("/bin/node", "--import", "{HERE}/cwd.mjs", "{HERE}/node_modules/@react-router/serve/bin.cjs", "{HERE}/build/server/index.js")
