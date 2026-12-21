package android.net

import android.os.Parcel

/** Minimal JVM-only [Uri] stub so unit tests can invoke [android.content.ContentProvider] methods. */
class StubUri : Uri() {
    override fun isHierarchical(): Boolean = true
    override fun isRelative(): Boolean = false
    override fun getScheme(): String = "content"
    override fun getSchemeSpecificPart(): String = "//io.fastnet.plugin.clash.provider"
    override fun getEncodedSchemeSpecificPart(): String = getSchemeSpecificPart()
    override fun getAuthority(): String = "io.fastnet.plugin.clash.provider"
    override fun getEncodedAuthority(): String = getAuthority()
    override fun getUserInfo(): String? = null
    override fun getEncodedUserInfo(): String? = null
    override fun getHost(): String = getAuthority()
    override fun getPort(): Int = -1
    override fun getPath(): String = ""
    override fun getEncodedPath(): String = ""
    override fun getQuery(): String? = null
    override fun getEncodedQuery(): String? = null
    override fun getFragment(): String? = null
    override fun getEncodedFragment(): String? = null
    override fun getPathSegments(): MutableList<String> = mutableListOf()
    override fun getLastPathSegment(): String? = null
    override fun buildUpon(): Builder = Builder()
    override fun toString(): String = "content://io.fastnet.plugin.clash.provider"
    override fun describeContents(): Int = 0
    override fun writeToParcel(dest: Parcel, flags: Int) {}
}
