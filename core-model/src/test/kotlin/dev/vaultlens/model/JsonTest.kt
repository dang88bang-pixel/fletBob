package dev.vaultlens.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonTest {

    @Test
    fun `object builders emit braces and stay parseable`() {
        val json = Json.build {
            str("action", "A")
            num("seq", 7L)
            bool("ok", true)
            str("quoted", "a\"b\\c\nd")
        }
        assertTrue("JSON muss mit { beginnen: $json", json.startsWith("{"))
        assertTrue("JSON muss mit } enden: $json", json.endsWith("}"))

        val parsed = FlatJson.parseObject(json)
        assertNotNull(parsed)
        assertEquals("A", parsed!!["action"])
        assertEquals("7", parsed["seq"])
        assertEquals("true", parsed["ok"])
        assertEquals("a\"b\\c\nd", parsed["quoted"])
    }

    @Test
    fun `nested objects and arrays round trip`() {
        val json = Json.build {
            str("type", "bundle")
            array("items") {
                obj {
                    str("id", "1")
                    num("page", 2L)
                }
                add("plain")
            }
        }
        assertTrue(json.startsWith("{"))
        assertTrue(json.contains("\"items\":[{\"id\":\"1\",\"page\":2},\"plain\"]"))
    }

    @Test
    fun `array builder emits brackets`() {
        val json = Json.arrayBuild {
            obj { str("a", "b") }
            obj { str("c", "d") }
        }
        assertEquals("[{\"a\":\"b\"},{\"c\":\"d\"}]", json)
    }
}
