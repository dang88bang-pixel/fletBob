package dev.vaultlens.model

/**
 * Parser für flache JSON-Objekte mit ausschließlich String-Werten.
 * Reicht für Audit-JSONL; absichtlich kein vollständiger JSON-Parser.
 */
object FlatJson {

    fun parseObject(line: String): Map<String, String>? {
        var i = 0
        fun skipWs() { while (i < line.length && line[i].isWhitespace()) i++ }
        fun expect(ch: Char): Boolean {
            skipWs()
            if (i < line.length && line[i] == ch) { i++; return true }
            return false
        }

        if (!expect('{')) return null
        val out = LinkedHashMap<String, String>()
        skipWs()
        if (i < line.length && line[i] == '}') return out

        while (true) {
            val key = readString(line, i) ?: return null
            i = key.second
            if (!expect(':')) return null
            skipWs()
            if (i >= line.length) return null
            if (line[i] == '"') {
                val value = readString(line, i) ?: return null
                i = value.second
                out[key.first] = value.first
            } else {
                val start = i
                while (i < line.length && line[i] != ',' && line[i] != '}') i++
                val raw = line.substring(start, i).trim()
                out[key.first] = when (raw) {
                    "null" -> ""
                    else -> raw
                }
            }
            skipWs()
            if (i < line.length && line[i] == ',') { i++; continue }
            if (i < line.length && line[i] == '}') return out
            return null
        }
    }

    private fun readString(text: String, start: Int): Pair<String, Int>? {
        if (start >= text.length || text[start] != '"') return null
        val sb = StringBuilder()
        var i = start + 1
        while (i < text.length) {
            when (val ch = text[i]) {
                '"' -> return sb.toString() to (i + 1)
                '\\' -> {
                    i++
                    if (i >= text.length) return null
                    when (val esc = text[i]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (i + 4 >= text.length) return null
                            val code = text.substring(i + 1, i + 5).toIntOrNull(16) ?: return null
                            sb.append(code.toChar())
                            i += 4
                        }
                        else -> return null
                    }
                }
                else -> sb.append(ch)
            }
            i++
        }
        return null
    }
}
