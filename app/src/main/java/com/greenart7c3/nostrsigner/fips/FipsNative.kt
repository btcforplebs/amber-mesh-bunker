package com.greenart7c3.nostrsigner.fips

object FipsNative {
    const val ERR_UNAVAILABLE = -100

    private const val STOPPED = "{\"running\":false}"

    val isAvailable: Boolean by lazy { runCatching { System.loadLibrary("amber_fips") }.isSuccess }

    fun start(nodeKey: String, optionsJson: String): Int = if (isAvailable) nativeStart(nodeKey, optionsJson) else ERR_UNAVAILABLE

    fun generateNodeKey(): String? = if (isAvailable) nativeGenerateNodeKey() else null

    fun statusJson(): String = if (isAvailable) nativeStatusJson() ?: STOPPED else STOPPED

    fun share(localPort: Int): Int = if (isAvailable) nativeShare(localPort) else ERR_UNAVAILABLE

    fun unshare(): Int = if (isAvailable) nativeUnshare() else ERR_UNAVAILABLE

    fun stop() {
        if (isAvailable) nativeStop()
    }

    private external fun nativeStart(nodeKey: String, optionsJson: String): Int

    private external fun nativeGenerateNodeKey(): String?

    private external fun nativeStatusJson(): String?

    private external fun nativeShare(localPort: Int): Int

    private external fun nativeUnshare(): Int

    private external fun nativeStop()
}
