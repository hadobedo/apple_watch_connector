package dev.applewatchandroid.companion.apple_watch_companion

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.UUID

/** A separate channel so Apple-account commands never run through Bridge. */
internal class ApplePluginChannel(private val activity: Activity, engine: FlutterEngine) {
    private data class Pending(val result: MethodChannel.Result, val data: Bundle)
    private val plugin = "dev.applewatchandroid.bridge.appleplugin"
    private val service = ComponentName(plugin, "dev.applewatchandroid.bridge.ApplePluginService")
    private val installer = ComponentName(plugin, "dev.applewatchandroid.bridge.WatchAppInstallActivity")
    private val channel = MethodChannel(engine.dartExecutor.binaryMessenger, "dev.applewatchandroid.companion/apple_plugin")
    private val main = Handler(Looper.getMainLooper())
    private val pending = linkedMapOf<String, Pending>()
    private var remote: Messenger? = null
    private var bound = false
    private var picker: MethodChannel.Result? = null
    private val replies = Messenger(Handler(Looper.getMainLooper()) { message ->
        if (message.what != 101 || message.sendingUid != pluginUid()) return@Handler true
        val data = message.data
        val id = data.getString("requestId") ?: return@Handler true
        pending.remove(id)?.result?.success(resultMap(data))
        data.clear()
        true
    })
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            remote = Messenger(binder)
            pending.values.toList().filter { !it.data.isEmpty }.forEach(::send)
        }
        override fun onServiceDisconnected(name: ComponentName) {
            disconnect()
        }
        override fun onBindingDied(name: ComponentName) {
            disconnect()
        }
        override fun onNullBinding(name: ComponentName) {
            disconnect()
        }
    }

    init {
        channel.setMethodCallHandler(::handle)
    }

    private fun pluginUid(): Int {
        val pm = activity.packageManager
        if (pm.checkSignatures(activity.packageName, plugin) != PackageManager.SIGNATURE_MATCH) return -1
        return try { pm.getPackageUid(plugin, 0) } catch (_: PackageManager.NameNotFoundException) { -1 }
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        val available = pluginUid() >= 0
        if (call.method == "available") {
            result.success(available)
            return
        }
        if (!available) {
            result.success(mapOf("status" to "UNAVAILABLE"))
            return
        }
        if (call.method in setOf("chooseWatchApp", "openWatchAppInstaller", "importMacAdi")) {
            if (picker != null) {
                result.success(mapOf("status" to "BUSY"))
                return
            }
            try {
                val component = if (call.method == "importMacAdi")
                    ComponentName(plugin, "dev.applewatchandroid.bridge.MacAdiImportActivity") else installer
                val intent = Intent().setComponent(component)
                if (call.method != "openWatchAppInstaller") {
                    picker = result
                    @Suppress("DEPRECATION")
                    activity.startActivityForResult(intent.putExtra("pickOnly", true), PICK_REQUEST)
                } else {
                    activity.startActivity(intent)
                    result.success(mapOf("status" to "OPENED"))
                }
            } catch (_: android.content.ActivityNotFoundException) {
                picker = null
                result.success(mapOf("status" to "UNAVAILABLE"))
            } catch (_: SecurityException) {
                picker = null
                result.success(mapOf("status" to "UNAVAILABLE"))
            }
            return
        }
        if (pending.size >= 8) {
            result.success(mapOf("status" to "BUSY"))
            return
        }
        val id = UUID.randomUUID().toString()
        val data = Bundle().apply {
            putString("method", call.method)
            putString("requestId", id)
            for (key in listOf("appleId", "password", "verificationCode", "devicePasscode",
                    "recoveryOption", "installJob", "teamId")) {
                call.argument<String>(key)?.takeIf { it.length <= 16_384 }?.let { putString(key, it) }
            }
            if (call.method == "appleAuthWatchStatus") putBoolean("refresh", call.argument<Boolean>("refresh") == true)
            putBoolean("developerModeAcknowledged", call.argument<Boolean>("developerModeAcknowledged") == true)
        }
        val request = Pending(result, data)
        pending[id] = request
        if (remote != null) {
            send(request)
        } else if (!bound) {
            bound = try {
                activity.bindService(Intent().setComponent(service), connection, Context.BIND_AUTO_CREATE)
            } catch (_: SecurityException) { false }
            if (!bound) disconnect()
        }
        main.postDelayed({
            pending.remove(id)?.let {
                it.data.clear()
                it.result.success(mapOf("status" to "TIMEOUT"))
            }
        }, 245_000)
    }

    private fun send(request: Pending) {
        val message = Message.obtain(null, 1)
        message.replyTo = replies
        message.data = request.data
        try { remote?.send(message) }
        catch (_: RemoteException) { disconnect() }
        finally { request.data.clear() }
    }

    fun activityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != PICK_REQUEST) return false
        picker?.success(if (resultCode == Activity.RESULT_OK && data?.extras != null) {
            resultMap(data.extras!!)
        } else {
            mapOf("status" to "CANCELLED")
        })
        picker = null
        return true
    }

    private fun resultMap(data: Bundle): Map<String, Any> = buildMap {
        for (key in listOf("status", "stage", "recoveryOptions", "developerTeams", "installJob",
                "librarySource", "musicVersionName", "appName", "bundleIdentifier", "minimumWatchOs", "installError", "code", "installStage")) {
            data.getString(key)?.let { put(key, it) }
        }
        data.getBundle("installedLibraryDigests")?.let { hashes ->
            put("installedLibraryDigests", hashes.keySet().associateWith { hashes.getString(it) })
        }
        for (key in listOf("musicVersionCode", "httpStatus", "serverCode", "bytesSent", "totalBytes", "elapsedMs",
                "estimatedSecondsRemaining", "bytesPerSecond", "installPercent")) {
            if (data.containsKey(key)) {
                @Suppress("DEPRECATION")
                (data.get(key) as? Number)?.let { put(key, it.toLong()) }
            }
        }
    }

    private fun disconnect() {
        remote = null
        if (bound) activity.unbindService(connection)
        bound = false
        val outstanding = pending.values.toList()
        pending.clear()
        outstanding.forEach {
            it.data.clear()
            it.result.success(mapOf("status" to "UNAVAILABLE"))
        }
    }

    fun close() {
        channel.setMethodCallHandler(null)
        main.removeCallbacksAndMessages(null)
        disconnect()
        picker?.success(mapOf("status" to "CANCELLED"))
        picker = null
    }

    private companion object { const val PICK_REQUEST = 4207 }
}
