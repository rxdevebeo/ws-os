// Отказывает в любом запросе, едва увидев его начало, и закрывает соединение,
// не дочитав тела (tools/test-upload.sh).
const REFUSAL = "HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig";
Bun.listen({
  hostname: "0.0.0.0",
  port: Number(process.env.PORT),
  socket: {
    data(socket) {
      socket.end(REFUSAL);
    },
  },
});
