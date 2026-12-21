-- Смесь запросов к userland/js/shop.js для wrk (этап 11а):
--   wrk -t2 -c48 -d20s --latency -s tools/bench/shop.lua http://HOST:3000
-- Доли: поиск 30%, страница товара (HTML, gzip) 20%, товар в JSON 15%,
-- главная (HTML, gzip) 10%, корзина (POST) 10%, проверка токена 5%,
-- агрегаты 5%, CSV категории 5%. Браузеры шлют Accept-Encoding: gzip —
-- его шлют и здесь (кроме JSON-клиента API).
local cats = {"books","music","garden","kitchen","toys","sports","tools","office","outdoor","beauty","games","pets"}
local words = {"red","lamp","smart","chair","eco","mug","tent","golden","clock","urban",""}
local sorts = {"price","-price","rating","name"}
local token = nil
local gz = {["Accept-Encoding"] = "gzip"}
local js = {["Content-Type"] = "application/json"}

function setup(thread)
  thread:set("id", math.random(1, 1000000))
end

function init(args)
  math.randomseed(os.time() + (id or 0))
end

local function pick(t) return t[math.random(#t)] end

request = function()
  local r = math.random(100)
  if token == nil or r <= 1 then
    return wrk.format("POST", "/api/login", js, '{"user":"bench' .. math.random(1000) .. '"}')
  elseif r <= 30 then
    local q = pick(words) .. "%20" .. pick(words)
    local path = "/api/products?q=" .. q .. "&sort=" .. pick(sorts) .. "&page=" .. math.random(3)
    if math.random(2) == 1 then path = path .. "&category=" .. pick(cats) end
    return wrk.format("GET", path)
  elseif r <= 50 then
    return wrk.format("GET", "/p/" .. math.random(5000), gz)
  elseif r <= 65 then
    return wrk.format("GET", "/api/products/" .. math.random(5000))
  elseif r <= 75 then
    return wrk.format("GET", "/", gz)
  elseif r <= 85 then
    local items = {}
    for i = 1, math.random(1, 6) do
      items[#items + 1] = '{"id":' .. math.random(5000) .. ',"qty":' .. math.random(1, 4) .. '}'
    end
    return wrk.format("POST", "/api/cart", js, '{"items":[' .. table.concat(items, ",") .. '],"coupon":"SAVE10"}')
  elseif r <= 90 then
    return wrk.format("GET", "/api/me", {["Authorization"] = "Bearer " .. token})
  elseif r <= 95 then
    return wrk.format("GET", "/api/stats", gz)
  else
    return wrk.format("GET", "/api/report.csv?category=" .. pick(cats), gz)
  end
end

response = function(status, headers, body)
  if token == nil and status == 200 then
    local t = body:match('"token":"([^"]+)"')
    if t then token = t end
  end
end
