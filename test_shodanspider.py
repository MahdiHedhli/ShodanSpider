import ipaddress
import unittest
from unittest.mock import patch

from shodanspider import SpiderError, api_page_ips, facet_page, paginate_api, parse_facet_page


class ParserTests(unittest.TestCase):
    def test_facet_parser_uses_labels_not_encoded_href_text(self):
        html = """
        <h6>// Total: 2,000</h6>
        <a href='/search?query=x+ip%3A%221.2.3.4%22'><strong>1.2.3.4</strong></a>
        <a href='/search?query=x+ip%3A%22192.168.1.2%22'><strong>192.168.1.2</strong></a>
        """
        result = parse_facet_page(html)
        self.assertEqual(result.ips, ["1.2.3.4"])
        self.assertEqual(result.total, 2000)

    def test_api_page_accepts_ip_string_and_integer(self):
        result = api_page_ips(
            {
                "matches": [
                    {"ip_str": "8.8.8.8"},
                    {"ip": int(ipaddress.IPv4Address("1.1.1.1"))},
                    {"ip_str": "10.0.0.1"},
                    {"ip_str": "8.8.8.8"},
                ]
            }
        )
        self.assertEqual(result, ["1.1.1.1", "8.8.8.8"])

    def test_empty_gated_facet_is_rejected(self):
        with patch("shodanspider._request", return_value=(200, "<p>Please log in to use search filters.</p>")):
            with self.assertRaisesRegex(SpiderError, "login or rate-limit"):
                facet_page("product:Ollama", 1)


class PaginationTests(unittest.TestCase):
    def test_pagination_deduplicates_and_stops_on_short_page(self):
        first = [
            {"ip_str": str(ipaddress.IPv4Address(134744064 + i))}
            for i in range(100)
        ]
        pages = {
            1: {"total": 102, "matches": first},
            2: {"total": 102, "matches": [first[-1], {"ip_str": "9.9.9.9"}]},
        }
        calls = []
        ips, total, fetched = paginate_api(lambda page: calls.append(page) or pages[page], 10, 0)
        self.assertEqual(calls, [1, 2])
        self.assertEqual(len(ips), 101)
        self.assertEqual(total, 102)
        self.assertEqual(fetched, 2)

    def test_repeated_page_stops(self):
        page = {"total": 250, "matches": [{"ip_str": "8.8.8.8"}] * 100}
        calls = []
        ips, total, fetched = paginate_api(lambda p: calls.append(p) or page, 10, 0)
        self.assertEqual(calls, [1, 2])
        self.assertEqual(ips, ["8.8.8.8"])
        self.assertEqual(total, 250)
        self.assertEqual(fetched, 2)


if __name__ == "__main__":
    unittest.main()
