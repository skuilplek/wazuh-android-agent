package io.github.hannescoetzee.wazuhagent.export

import org.junit.Assert.assertEquals
import org.junit.Test

class CsvTest {
    @Test
    fun quotesOnlyWhatNeedsIt() {
        assertEquals("plain text", csvCell("plain text"))
        assertEquals("\"a,b\"", csvCell("a,b"))
        assertEquals("\"{\"\"a\"\":1}\"", csvCell("{\"a\":1}"))
        assertEquals("\"two\nlines\"", csvCell("two\nlines"))
    }

    @Test
    fun aSpreadsheetDoesNotRunAnAppNameAsAFormula() {
        assertEquals("'=1+1", csvCell("=1+1"))
        assertEquals("\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\"", csvCell("=HYPERLINK(\"http://x\",\"y\")"))
        assertEquals("'@cmd", csvCell("@cmd"))
    }
}
