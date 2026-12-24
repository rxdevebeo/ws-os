# The app of wsos init: the standard library only. With gems: bundle install
# into vendor/bundle and a server such as Puma.
require "socket"

server = TCPServer.new("127.0.0.1", Integer(ENV.fetch("PORT")))
loop do
  Thread.new(server.accept) do |client|
    path = client.gets.to_s.split[1]
    while (line = client.gets) && line != "\r\n"; end
    body = path == "/healthz" ? "ok\n" : "It works.\n"
    client.write "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
  rescue SystemCallError, IOError
    nil
  ensure
    client.close
  end
end
