// Программа, которая то обрывает соединение без ответа, то отвечает долго
// (tools/test-stall.sh).
//   POST /drop      соединение закрывается без ответа
//   GET /wait?ms=N  ответ через N мс
Bun.listen({
  hostname: "0.0.0.0",
  port: Number(process.env.PORT ?? 3000),
  socket: {
    data(socket, chunk) {
      const path = chunk.toString().split(" ")[1] ?? "/";
      if (path.startsWith("/drop")) return void socket.end();
      const ms = Number(path.split("ms=")[1] ?? 0);
      setTimeout(
        () => socket.write("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n"),
        ms,
      );
    },
  },
});
