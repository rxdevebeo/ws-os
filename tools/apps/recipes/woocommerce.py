"""WooCommerce: товар и заказы поверх WordPress."""
from _php import PhpApp
import wordpress


class Recipe(wordpress.Recipe):
    versions = ("11.4.0", "11.4.1")
    plugins = ("woocommerce/woocommerce.php",)
    memory = 448
    # Проверяет, может ли писать в свой каталог.
    usual = r"write to /app/woocommerce/\.well-known refused"
    php = ("memory_limit=256M",)

    def build(self, b):
        woo, b.v = b.v, "7.2"
        self.unpack(b)
        b.unpack(f"https://downloads.wordpress.org/plugin/woocommerce.{woo}.zip", to="$OUT/wp-content/plugins")
        b.v = woo
        self.finish(b, self.install())

    def main(self, s):
        p = s.http("POST", "/?rest_route=/wc/v3/products", {"name": "Thing", "type": "simple", "regular_price": "10.00"}, timeout=60).json
        s.memo["product"] = p["id"]
        o = s.http("POST", "/?rest_route=/wc/v3/orders", {"line_items": [{"product_id": p["id"], "quantity": 2}], "set_paid": True}, timeout=60).json
        assert o["total"] == "20.00", o["total"]
        s.http("GET", f"/?product=thing&p={p['id']}&post_type=product").find("(Thing)")

    def write(self, s, mark):
        s.http("POST", "/?rest_route=/wc/v3/orders", {"billing": {"first_name": mark, "last_name": mark, "email": mark + "@apps.test"}, "line_items": [{"product_id": s.memo["product"], "quantity": 1}]}, timeout=20)

    def has(self, s, mark):
        return bool(s.http("GET", f"/?rest_route=/wc/v3/orders&search={mark}", timeout=60).json)
