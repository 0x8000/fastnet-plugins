package io.fastnet.plugin.clash

import android.content.ContentValues
import android.net.StubUri
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ClashNativePluginProviderTest {
    @Test
    fun constantsMatchHostDiscoveryContract() {
        assertEquals(
            "io.fastnet.plugin.ACTION_NATIVE_PLUGIN",
            ClashNativePluginProvider.ACTION_NATIVE_PLUGIN
        )
        assertEquals("clash", ClashNativePluginProvider.PLUGIN_ID)
        assertEquals("libfastnet_plugin_clash.so", ClashNativePluginProvider.BINARY_FILENAME)
    }

    @Test
    fun providerInitializesAndRejectsAllDataAndFileOperations() {
        val provider = ClashNativePluginProvider()
        val uri = StubUri()
        assertTrue(provider.onCreate())
        assertNull(provider.getType(uri))
        assertNull(provider.query(uri, null, null, null, null))
        assertThrows(UnsupportedOperationException::class.java) {
            provider.insert(uri, ContentValues())
        }
        assertThrows(UnsupportedOperationException::class.java) {
            provider.delete(uri, null, null)
        }
        assertThrows(UnsupportedOperationException::class.java) {
            provider.update(uri, ContentValues(), null, null)
        }
        assertThrows(UnsupportedOperationException::class.java) {
            provider.openFile(uri, "r")
        }
    }
}
