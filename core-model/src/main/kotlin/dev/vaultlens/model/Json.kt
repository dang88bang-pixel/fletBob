package dev.vaultlens.model

/**
 * Minimaler, deterministischer JSON-Writer (keine Reflexion, keine externe Abhängigkeit).
 * Wird für Audit-JSONL, CASE/UCO-Exporte und Manifeste verwendet.
 * Die Feldreihenfolge bleibt exakt die Aufrufreihenfolge.
 */
object Json {

    fun build(block: JsonObjectScope.() -> Unit): String {
        val sb = StringBuilder(256)
        sb.append('{')
        JsonObjectScope(sb).apply(block)
        sb.append('}')
        return sb.toString()
    }

    fun arrayBuild(block: JsonArrayScope.() -> Unit): String {
        val sb = StringBuilder(128)
        sb.append('[')
        JsonArrayScope(sb).apply(block)
        sb.append(']')
        return sb.toString()
    }

    internal fun escape(value: String): String {
        val sb = StringBuilder(value.length + 8)
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch < ' ') {
                    sb.append("\\u").append(ch.code.toString(16).padStart(4, '0'))
                } else {
                    sb.append(ch)
                }
            }
        }
        return sb.toString()
    }
}

class JsonObjectScope internal constructor(private val sb: StringBuilder) {
    private var first = true

    private fun key(name: String) {
        require(name.isNotEmpty()) { "JSON-Schlüssel darf nicht leer sein" }
        if (!first) sb.append(',')
        first = false
        sb.append('"').append(Json.escape(name)).append("\":")
    }

    fun str(name: String, value: String?) {
        key(name)
        if (value == null) sb.append("null") else sb.append('"').append(Json.escape(value)).append('"')
    }

    fun num(name: String, value: Long) {
        key(name); sb.append(value)
    }

    fun num(name: String, value: Double) {
        key(name)
        require(!value.isNaN() && !value.isInfinite()) { "JSON kennt keine NaN/Infinity-Werte" }
        sb.append(value)
    }

    fun bool(name: String, value: Boolean) {
        key(name); sb.append(if (value) "true" else "false")
    }

    fun nil(name: String) {
        key(name); sb.append("null")
    }

    fun obj(name: String, block: JsonObjectScope.() -> Unit) {
        key(name)
        sb.append('{')
        val nested = JsonObjectScope(sb)
        nested.block()
        sb.append('}')
    }

    fun array(name: String, block: JsonArrayScope.() -> Unit) {
        key(name)
        sb.append('[')
        val nested = JsonArrayScope(sb)
        nested.block()
        sb.append(']')
    }

    fun strings(name: String, values: Iterable<String>) {
        array(name) { values.forEach { add(it) } }
    }
}

class JsonArrayScope internal constructor(private val sb: StringBuilder) {
    private var first = true

    private fun sep() {
        if (!first) sb.append(',')
        first = false
    }

    fun add(value: String) {
        sep(); sb.append('"').append(Json.escape(value)).append('"')
    }

    fun add(value: Long) {
        sep(); sb.append(value)
    }

    fun add(value: Boolean) {
        sep(); sb.append(if (value) "true" else "false")
    }

    fun obj(block: JsonObjectScope.() -> Unit) {
        sep(); sb.append('{')
        JsonObjectScope(sb).block()
        sb.append('}')
    }

    fun array(block: JsonArrayScope.() -> Unit) {
        sep(); sb.append('[')
        JsonArrayScope(sb).block()
        sb.append(']')
    }
}
