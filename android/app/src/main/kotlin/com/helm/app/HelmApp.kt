package com.helm.app

import android.app.Activity
import android.app.Application
import android.os.Bundle
import com.helm.app.core.ipc.MihomoGateway
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.data.AndroidAppSigningProvider
import com.helm.app.data.AndroidInstalledAppProvider
import com.helm.app.data.AppFilterRepository
import com.helm.app.data.ConfigRepository
import com.helm.app.data.ConnectivityProbeRepository
import com.helm.app.data.DiagnosticsRepository
import com.helm.app.data.DynamicRuleRepository
import com.helm.app.data.HotspotAliasStore
import com.helm.app.data.ProxyRepository
import com.helm.app.data.SharedPrefsHotspotAliasStore
import com.helm.app.data.SharedPrefsNodeDelayStore
import com.helm.app.data.StatusRepository

/**
 * 极简 Application：初始化轻量化 IPC 与业务仓库容器，并在切后台 5 秒后主动释放连接。
 * 严禁启动任何后台常驻 Service、WorkManager 轮询或保活进程。
 */
class HelmApp : Application() {
    val rpcClient: HelmRpcClient by lazy {
        HelmRpcClient(
            clientName = "helm-apk",
            clientVersion = BuildConfig.VERSION_NAME,
        )
    }

    val mihomoGateway: MihomoGateway by lazy {
        MihomoGateway(rpcClient)
    }

    val statusRepository: StatusRepository by lazy {
        StatusRepository(rpcClient)
    }

    val proxyRepository: ProxyRepository by lazy {
        ProxyRepository(mihomoGateway, SharedPrefsNodeDelayStore(this))
    }

    val connectivityProbeRepository: ConnectivityProbeRepository by lazy {
        ConnectivityProbeRepository(gateway = mihomoGateway)
    }

    val diagnosticsRepository: DiagnosticsRepository by lazy {
        DiagnosticsRepository(rpcClient, mihomoGateway)
    }

    val appFilterRepository: AppFilterRepository by lazy {
        AppFilterRepository(rpcClient, AndroidInstalledAppProvider(this))
    }

    val configRepository: ConfigRepository by lazy {
        ConfigRepository(rpcClient, mihomoGateway, AndroidAppSigningProvider(this))
    }

    val hotspotAliasStore: HotspotAliasStore by lazy {
        SharedPrefsHotspotAliasStore(this)
    }

    val dynamicRuleRepository: DynamicRuleRepository by lazy {
        DynamicRuleRepository(rpcClient, mihomoGateway, hotspotAliasStore)
    }

    private var startedActivities = 0

    override fun onCreate() {
        super.onCreate()
        registerActivityLifecycleCallbacks(
            object : ActivityLifecycleCallbacks {
                override fun onActivityStarted(activity: Activity) {
                    if (startedActivities == 0) {
                        rpcClient.onAppForeground()
                    }
                    startedActivities += 1
                }

                override fun onActivityStopped(activity: Activity) {
                    startedActivities = (startedActivities - 1).coerceAtLeast(0)
                    if (startedActivities == 0 && !activity.isChangingConfigurations) {
                        rpcClient.onAppBackground()
                    }
                }

                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
                override fun onActivityResumed(activity: Activity) = Unit
                override fun onActivityPaused(activity: Activity) = Unit
                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
                override fun onActivityDestroyed(activity: Activity) = Unit
            },
        )
    }
}
