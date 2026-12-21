const h = await Bun.password.hash("secret", { algorithm: "argon2id" });
const ok = await Bun.password.verify("secret", h);
const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("k".repeat(32)), {name:"HMAC", hash:"SHA-256"}, false, ["sign"]);
const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("header.payload"));
console.log(ok, sig.byteLength);
