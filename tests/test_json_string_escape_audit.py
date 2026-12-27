import unittest
from json_string_escape_audit import audit

class EscapeTests(unittest.TestCase):
    def test_escaped_newline(self):
        result = audit('{"x":"a\\nb"}')
        self.assertEqual(result["findings"][0]["escapes"], ["\\n"])
        self.assertIn("U+000A", result["findings"][0]["controlCodepoints"])
    def test_unicode_escape(self):
        result = audit('{"x":"\\u0001"}')
        self.assertIn("U+0001", result["findings"][0]["controlCodepoints"])
    def test_no_escape(self):
        self.assertEqual(audit('{"x":"hello"}')["findingCount"], 0)
    def test_invalid_json_location(self):
        result = audit('{\n"x": }')
        self.assertFalse(result["validJson"])
        self.assertEqual(result["error"]["line"], 2)
    def test_multiline_positions(self):
        self.assertEqual(audit('{\n"x":"\\t"\n}')["findings"][0]["line"], 2)

    def test_cr_and_crlf_positions(self):
        for separator in ("\r", "\r\n"):
            with self.subTest(separator=repr(separator)):
                result = audit("{" + separator + '"x":"\\t"' + separator + "}")
                finding = result["findings"][0]
                self.assertEqual((finding["line"], finding["column"]), (2, 5))

if __name__ == "__main__": unittest.main()
