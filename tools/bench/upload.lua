-- Загрузка на сервер: POST с телом в KB КиБ (wrk ... -- KB).
function init(args)
  wrk.method = "POST"
  wrk.body = string.rep("0123456789abcdef", 64 * tonumber(args[1] or 64))
  wrk.headers["Content-Type"] = "application/octet-stream"
end
