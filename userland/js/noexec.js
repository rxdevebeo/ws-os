// Запускаются ли записанные файлы как код (tools/test-noexec.sh).
//   GET /load?dir=D    скопировать библиотеку выпуска в D и загрузить копию:
//                      «loaded» или ошибка
//   GET /jit           горячий цикл (JIT): «jit СУММА»
import { dlopen } from "bun:ffi";
import { copyFileSync } from "node:fs";

const LIB = "/usr/lib/libgcc_s.so.1";
const symbols = { _Unwind_GetIP: { args: ["ptr"], returns: "ptr" } };
let copies = 0;

Bun.serve({
  port: Number(process.env.PORT),
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/load") {
      const file = `${url.searchParams.get("dir")}/lib${++copies}.so`;
      try {
        copyFileSync(LIB, file);
        dlopen(file, symbols);
        return new Response("loaded\n");
      } catch (e) {
        return new Response(`${e.message}\n`);
      }
    }
    if (url.pathname === "/jit") {
      let sum = 0;
      for (let i = 0; i < 5e6; i++) sum = (sum + i * 7) % 1000003;
      return new Response(`jit ${sum}\n`);
    }
    return new Response("noexec\n");
  },
});
