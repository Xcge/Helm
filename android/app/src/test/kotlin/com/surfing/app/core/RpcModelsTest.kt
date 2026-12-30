package com.surfing.app.core

import com.surfing.app.core.ipc.RootStdioTransportFactory
import com.surfing.app.core.proto.CoreState
import com.surfing.app.core.proto.DaemonCaps
import com.surfing.app.core.proto.DaemonEventPayload
import com.surfing.app.core.proto.FirewallPhase
import com.surfing.app.core.proto.GateState
import com.surfing.app.core.proto.HelloResult
import com.surfing.app.core.proto.LogChannel
import com.surfing.app.core.proto.RpcErrorCode
import com.surfing.app.core.proto.ServerMessage
import com.surfing.app.core.proto.SurfJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RpcModelsTest {
    @Test
    fun distinguishesResponseAndEventAndParsesTypedPayloads() {
        val respRaw = """{"v":1,"id":42,"result":{"ok":true}}"""
        val respMsg = ServerMessage.decode(respRaw)
        assertTrue(respMsg is ServerMessage.ResponseMsg)
        assertEquals(42L, (respMsg as ServerMessage.ResponseMsg).response.id)

        val fwEventRaw = """
            {
              "v": 1,
              "event": "firewall.phase",
              "ts_ms": 1735473600000,
              "payload": {
                "kind": "firewall_phase_changed",
                "phase": "ready",
                "gate": "armed"
              }
            }
        """.trimIndent()
        val fwMsg = ServerMessage.decode(fwEventRaw) as ServerMessage.EventMsg
        val fwPayload = fwMsg.event.parsePayload() as DaemonEventPayload.FirewallPhaseChanged
        assertEquals(FirewallPhase.READY, fwPayload.phase)
        assertEquals(GateState.ARMED, fwPayload.gate)

        val wsEventRaw = """
            {
              "v": 1,
              "event": "mihomo.ws",
              "ts_ms": 1735473600001,
              "payload": {
                "kind": "mihomo_stream",
                "stream_id": "ws_1",
                "path": "/traffic",
                "payload": "{\"up\":12,\"down\":34}"
              }
            }
        """.trimIndent()
        val wsMsg = ServerMessage.decode(wsEventRaw) as ServerMessage.EventMsg
        val wsPayload = wsMsg.event.parsePayload() as DaemonEventPayload.MihomoStream
        assertEquals("ws_1", wsPayload.streamId)
        assertEquals("/traffic", wsPayload.path)
        assertTrue(wsPayload.payload.contains("\"up\":12"))

        val logEventRaw = """
            {
              "v": 1,
              "event": "log.line",
              "ts_ms": 1735473600002,
              "payload": {
                "kind": "log_line",
                "channel": "firewall",
                "level": "INFO",
                "line": "gate armed"
              }
            }
        """.trimIndent()
        val logPayload = (ServerMessage.decode(logEventRaw) as ServerMessage.EventMsg)
            .event.parsePayload() as DaemonEventPayload.LogLine
        assertEquals(LogChannel.FIREWALL, logPayload.channel)
        assertEquals("gate armed", logPayload.line)

        val coreEventRaw = """
            {
              "v": 1,
              "event": "core.state",
              "ts_ms": 1735473600003,
              "payload": {
                "kind": "core_state_changed",
                "state": "running",
                "pid": 14892
              }
            }
        """.trimIndent()
        val corePayload = (ServerMessage.decode(coreEventRaw) as ServerMessage.EventMsg)
            .event.parsePayload() as DaemonEventPayload.CoreStateChanged
        assertEquals(CoreState.RUNNING, corePayload.state)
        assertEquals(14892, corePayload.pid)
    }

    @Test
    fun ignoresUnknownFutureFieldsAndEventKinds() {
        val futureHello = """
            {
              "proto_ver": 1,
              "daemon_ver": "8.2.0",
              "caps": ["tx_config", "events_stream", "future_cap"],
              "unknown_nested": {"x": 1}
            }
        """.trimIndent()
        val parsed = SurfJson.decodeFromString(HelloResult.serializer(), futureHello)
        assertEquals(1, parsed.protoVer)
        assertTrue(DaemonCaps.TX_CONFIG in parsed.caps)

        val futureEvent = """
            {
              "v": 1,
              "event": "future.notice",
              "ts_ms": 1735473600009,
              "payload": {"kind": "future_kind_v2", "value": 99}
            }
        """.trimIndent()
        val payload = (ServerMessage.decode(futureEvent) as ServerMessage.EventMsg)
            .event.parsePayload()
        assertTrue(payload is DaemonEventPayload.Unknown)
        assertEquals("future_kind_v2", (payload as DaemonEventPayload.Unknown).kind)
    }

    @Test
    fun mapsAllRpcErrorCodesAndSafelyQuotesRootShellCommand() {
        assertEquals(RpcErrorCode.E_UNAUTHORIZED, RpcErrorCode.fromWire("E_UNAUTHORIZED"))
        assertEquals(RpcErrorCode.E_CONFIG_ROLLED_BACK, RpcErrorCode.fromWire("E_CONFIG_ROLLED_BACK"))
        assertEquals(RpcErrorCode.UNKNOWN, RpcErrorCode.fromWire("E_FUTURE_CODE"))

        val cmd = RootStdioTransportFactory.buildShellCommand(
            socketPath = "/dev/.surfing/surfd.sock",
            candidates = listOf("/data/adb/modules/Surfing/bin/surfctl", "/data/adb/modules/Surfing/bin/surfd"),
        )
        assertTrue(cmd.contains("exec '/data/adb/modules/Surfing/bin/surfctl' rpc-stdio --socket '/dev/.surfing/surfd.sock'"))
        assertTrue(cmd.contains("exec '/data/adb/modules/Surfing/bin/surfd' ctl rpc-stdio --socket '/dev/.surfing/surfd.sock'"))
    }
}
