"""Nuxt: страница на сервере и API Nitro."""
from _js import JsApp

LOAD = "const db = () => import(/* @vite-ignore */ process.env.DB_MODULE);\n"


class Recipe(JsApp):
    deps = {"nuxt": "4.7.1"}
    scripts = {"build": "nuxt build"}
    steps = "npm install --no-audit --no-fund && npm run build"
    after = "mv $OUT/.output ${OUT}.new; mv $OUT/lib ${OUT}.new/; rm -rf $OUT; mv ${OUT}.new $OUT"
    files = {
        "nuxt.config.ts": "export default defineNuxtConfig({ compatibilityDate: '2026-12-01', telemetry: false });\n",
        "app/app.vue": "<script setup>\nconst { data } = await useFetch('/api/count');\n</script>\n<template><h1>{{ `notes: ${data.n}` }}</h1></template>\n",
        "server/api/count.get.js": LOAD + "export default defineEventHandler(async () => ({ n: await (await db()).count() }));\n",
        "server/api/notes.get.js": LOAD + "export default defineEventHandler(async (e) => (await db()).find(getQuery(e).title));\n",
        "server/api/notes.post.js": LOAD + "export default defineEventHandler(async (e) => (await db()).add((await readBody(e)).title));\n",
    }
    command = ("/bin/node", "{HERE}/server/index.mjs")
