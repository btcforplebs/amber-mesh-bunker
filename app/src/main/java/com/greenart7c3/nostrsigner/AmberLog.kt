package com.greenart7c3.nostrsigner

import android.util.Log
import com.greenart7c3.nostrsigner.fips.redactFipsDoorToken

object AmberLog {
    fun v(tag: String, message: String) {
        if (BuildConfig.DEBUG) Log.v(tag, redactFipsDoorToken(message))
    }

    fun v(tag: String, message: String?, throwable: Throwable?) {
        if (BuildConfig.DEBUG) Log.v(tag, message?.let(::redactFipsDoorToken), throwable)
    }

    fun d(tag: String, message: String) {
        if (BuildConfig.DEBUG) Log.d(tag, redactFipsDoorToken(message))
    }

    fun d(tag: String, message: String?, throwable: Throwable?) {
        if (BuildConfig.DEBUG) Log.d(tag, message?.let(::redactFipsDoorToken), throwable)
    }

    fun i(tag: String, message: String) {
        if (BuildConfig.DEBUG) Log.i(tag, redactFipsDoorToken(message))
    }

    fun i(tag: String, message: String?, throwable: Throwable?) {
        if (BuildConfig.DEBUG) Log.i(tag, message?.let(::redactFipsDoorToken), throwable)
    }

    fun w(tag: String, message: String) {
        if (BuildConfig.DEBUG) Log.w(tag, redactFipsDoorToken(message))
    }

    fun w(tag: String, message: String?, throwable: Throwable?) {
        if (BuildConfig.DEBUG) Log.w(tag, message?.let(::redactFipsDoorToken), throwable)
    }

    fun e(tag: String, message: String) {
        if (BuildConfig.DEBUG) Log.e(tag, redactFipsDoorToken(message))
    }

    fun e(tag: String, message: String?, throwable: Throwable?) {
        if (BuildConfig.DEBUG) Log.e(tag, message?.let(::redactFipsDoorToken), throwable)
    }
}
