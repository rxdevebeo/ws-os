"""Next.js, сборка standalone: страница на сервере, ISR, API."""
from _js import JsApp

LOAD = "const db = () => import(/* webpackIgnore: true */ /* turbopackIgnore: true */ process.env.DB_MODULE);\n"


class Recipe(JsApp):
    deps = {"next": "16.5.3", "react": "19.3.1", "react-dom": "19.3.1"}
    scripts = {"build": "next build"}
    steps = "npm install --no-audit --no-fund && npm run build"
    after = """cp -r $OUT/.next/standalone ${OUT}.new; cp -r $OUT/.next/static ${OUT}.new/.next/static; cp -r $OUT/lib ${OUT}.new/; rm -rf $OUT; mv ${OUT}.new $OUT"""
    files = {
        "next.config.mjs": "export default { output: 'standalone', outputFileTracingRoot: import.meta.dirname };\n",
        "app/layout.js": "export default function L({ children }) { return <html><body>{children}</body></html>; }\n",
        "app/page.js": LOAD + "export const dynamic = 'force-dynamic';\nexport default async function P() { return <h1>{`notes: ${await (await db()).count()}`}</h1>; }\n",
        "app/isr/page.js": "export const revalidate = 1;\nexport default function P() { return <p>{`made: ${Date.now()}`}</p>; }\n",
        "app/api/notes/route.js": LOAD + "export const dynamic = 'force-dynamic';\nexport async function GET(r) { return Response.json(await (await db()).find(new URL(r.url).searchParams.get('title'))); }\n"
                                  "export async function POST(r) { return Response.json(await (await db()).add((await r.json()).title)); }\n",
    }
    command = ("/bin/node", "{HERE}/server.js")
    # ISR переписывает собранные страницы: своя копия каталога на каждый запуск.
    more = {"writable": ["/app/next_/.next"]}

    def main(self, s):
        import time
        super().main(s)
        first = s.http("GET", "/isr").find(r"made: (\d+)")
        for _ in range(8):
            time.sleep(1.2)
            if s.http("GET", "/isr").find(r"made: (\d+)") != first:
                return
        raise AssertionError("страница ISR не обновляется")
