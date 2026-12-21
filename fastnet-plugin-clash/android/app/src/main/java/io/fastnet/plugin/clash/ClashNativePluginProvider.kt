package io.fastnet.plugin.clash

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.ParcelFileDescriptor

/**
 * Zero-data discovery beacon allowing FastNet (`com.fastnet.fast`) to locate
 * this companion APK's `applicationInfo.nativeLibraryDir` via
 * `PackageManager.queryIntentContentProviders` for explicit user TOFU approval
 * and OS Keychain-pinned APK X.509 SHA-256 certificate verification.
 *
 * All ContentResolver CRUD and file-open operations fail closed.
 */
class ClashNativePluginProvider : ContentProvider() {
    companion object {
        const val ACTION_NATIVE_PLUGIN = "io.fastnet.plugin.ACTION_NATIVE_PLUGIN"
        const val PLUGIN_ID = "clash"
        const val BINARY_FILENAME = "libfastnet_plugin_clash.so"
    }

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String? = null

    override fun query(
        uri: Uri,
        columnNames: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? {
        throw UnsupportedOperationException("ClashNativePluginProvider is a read-only discovery beacon")
    }

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int {
        throw UnsupportedOperationException("ClashNativePluginProvider is a read-only discovery beacon")
    }

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int {
        throw UnsupportedOperationException("ClashNativePluginProvider is a read-only discovery beacon")
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        throw UnsupportedOperationException("ClashNativePluginProvider does not serve files over IPC")
    }
}
