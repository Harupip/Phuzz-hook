import unittest

from instrumentation.zend.rest.schema import rest_schema_fields, rest_schema_value


class RestSchemaValueTests(unittest.TestCase):
    """WordPress answers 400 before the callback when a declared arg has the wrong type."""

    def test_value_passes_the_declared_type(self):
        for definition, expected in (
            ({"type": "integer"}, "1"),
            ({"type": "integer", "minimum": 5}, "5"),
            ({"type": "integer", "maximum": 0}, "0"),
            ({"type": "number"}, "1"),
            ({"type": "boolean"}, "1"),
            ({"type": "string", "enum": ["view", "edit"]}, "view"),
            ({"type": "string", "enum": ["", "asc"]}, "asc"),
            # uopz sorts keys as text, so more than ten options arrive as an object.
            ({"type": "string", "enum": {"0": "a", "10": "k", "2": "c"}}, "a"),
            ({"type": "string", "format": "date-time"}, "2026-01-01T00:00:00"),
            ({"type": "string", "format": "email"}, "probe@example.com"),
            ({"type": "array", "items": {"type": "integer"}}, "1"),
            ({"type": "array", "items": {"type": "string", "enum": ["publish"]}}, "publish"),
            ({"type": "object"}, ""),
            ({"type": ["boolean", "integer"]}, "1"),
        ):
            with self.subTest(definition=definition):
                self.assertEqual(rest_schema_value(definition), expected)

    def test_plain_text_is_kept_where_wordpress_accepts_it(self):
        for definition in ({"type": "string"}, {}, {"type": "string", "format": "uri"}, {"type": "array"},
                           {"type": ["boolean", "string"]}, {"required": True}, "broken", None):
            with self.subTest(definition=definition):
                self.assertIsNone(rest_schema_value(definition))


class RestSchemaFieldTests(unittest.TestCase):
    def request(self):
        return {"hook_coverage": {"registered_callbacks": {"cb": {
            # One callback on two methods: the flat copy describes only the last registration.
            "argument_definitions": {"id": {"type": "string"}},
            "rest_endpoint_definitions": [
                {"methods": ["POST"], "argument_definitions": {"id": {"type": "integer"}, "name": {"type": "string"}}},
                {"methods": ["GET"], "argument_definitions": {"id": {"type": "string"}}},
            ],
        }}}}

    def parameter(self, name, source, location, method="POST"):
        return {"name": name, "source": source, "location": location, "request_method": method}

    def test_fields_follow_the_method_and_config_section(self):
        form = self.parameter("id", "REST_FORM", "form")
        json_body = self.parameter("id", "REST_JSON", "json")
        query = self.parameter("id", "REST_QUERY", "query")
        for parameter, bucket in ((form, "body_params"), (json_body, "body_params"), (query, "query_params")):
            with self.subTest(source=parameter["source"]):
                self.assertEqual(rest_schema_fields([parameter], self.request(), "cb"),
                                 [{"bucket": bucket, "name": "id", "value": "1"}])
        self.assertEqual(rest_schema_fields([self.parameter("id", "REST_QUERY", "query", "GET")], self.request(), "cb"), [])

    def test_only_rest_parameters_with_a_declared_type_are_listed(self):
        self.assertEqual(rest_schema_fields([
            self.parameter("id", "POST", "form"), self.parameter("name", "REST_FORM", "form"),
            self.parameter("other", "REST_FORM", "form"),
        ], self.request(), "cb"), [])
        self.assertEqual(rest_schema_fields([self.parameter("id", "REST_FORM", "form")], self.request(), "missing"), [])
        self.assertEqual(rest_schema_fields([self.parameter("id", "REST_FORM", "form")], {}, "cb"), [])


if __name__ == "__main__":
    unittest.main()
