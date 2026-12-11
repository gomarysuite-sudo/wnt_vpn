package com.wntvpn.user

import java.util.UUID

/**
 * Pure local review, not a network probe or proof of a functioning VPN.
 * Only reviewed adapters may supply observations from real protocol/data checks.
 * The caller must filter current account/device grants and security policy,
 * bind profile versions to authenticated configuration, and invalidate results
 * when account, device, session, profile or network changes.
 */
internal object SmartSelection {
    const val MAX_NODES = 50
    const val SAMPLE_COUNT = 3
    const val MAX_AGE_MS = 60_000L
    const val TIMEOUT_MS = 3_000

    enum class Method { ICMP, TCP_CONNECT, AUTHENTICATED_PROBE }
    enum class Health {
        NOT_CHECKED, STALE, TRANSPORT_REACHABLE, HANDSHAKE_VERIFIED,
        DATA_PATH_VERIFIED, PROBE_FAILED, POLICY_BLOCKED, UNSUPPORTED
    }

    private val protocols = setOf("wireguard", "amneziawg", "vless", "openvpn",
        "openvpn-cloak", "openvpn-shadowsocks", "ikev2")

    data class Measurement(val serverId: String, val method: Method,
        val networkGeneration: String, val completedAtMs: Long,
        val samplesMs: List<Int?>)
    data class RankedNode(val serverId: String, val medianMs: Int,
        val successfulSamples: Int, val method: Method)
    data class Recommendation(val ranked: List<RankedNode>,
        val unavailable: List<String>, val unmeasured: List<String>) {
        val best: String? get() = ranked.firstOrNull()?.serverId
    }

    data class Profile(val serverId: String, val protocol: String,
        val profileVersionId: String)
    data class Observation(val profile: Profile, val networkGeneration: String,
        val completedAtMs: Long, val state: Health)
    data class ProfileLatency(val profile: Profile, val measurement: Measurement)
    data class ProtocolReview(val statuses: Map<Profile, Health>,
        val recommendation: Recommendation)

    private fun identifier(value: String): String {
        try {
            if (UUID.fromString(value).toString() != value) throw IllegalArgumentException()
        } catch (_: IllegalArgumentException) {
            throw ApiError("Invalid identifier")
        }
        return value
    }

    private fun generation(value: String): Boolean =
        Regex("[A-Za-z0-9]{1,64}").matches(value)

    private fun fresh(stamp: Long, now: Long): Boolean =
        stamp >= 0 && stamp <= now && now - stamp <= MAX_AGE_MS

    private fun context(network: String, now: Long, vararg sizes: Int) {
        if (!generation(network) || now < 0 || sizes.any { it > MAX_NODES })
            throw ApiError("Invalid selection context")
    }

    private fun profile(value: Profile): Profile {
        identifier(value.serverId)
        identifier(value.profileVersionId)
        if (value.protocol !in protocols) throw ApiError("Invalid protocol profile")
        return value
    }

    fun recommend(eligibleIds: List<String>, measurements: List<Measurement>,
        method: Method, networkGeneration: String, nowMs: Long): Recommendation {
        context(networkGeneration, nowMs, eligibleIds.size, measurements.size)
        val eligible = eligibleIds.map(::identifier).toSet()
        if (eligible.size != eligibleIds.size) throw ApiError("Duplicate eligible server")
        val seen = mutableSetOf<String>()
        val measured = mutableSetOf<String>()
        val ranked = mutableListOf<RankedNode>()
        val unavailable = mutableListOf<String>()
        for (item in measurements) {
            val key = identifier(item.serverId)
            if (!seen.add(key) || !generation(item.networkGeneration) ||
                item.completedAtMs < 0 || item.samplesMs.size != SAMPLE_COUNT ||
                item.samplesMs.any { it != null && it !in 1..TIMEOUT_MS })
                throw ApiError("Invalid or duplicate measurement")
            if (key !in eligible || item.method != method ||
                item.networkGeneration != networkGeneration ||
                !fresh(item.completedAtMs, nowMs)) continue
            measured.add(key)
            val samples = item.samplesMs.filterNotNull().sorted()
            if (samples.size < 2) {
                unavailable.add(key)
                continue
            }
            // Match Windows: integer median, half milliseconds rounded up.
            val delay = if (samples.size == 2) (samples[0] + samples[1] + 1) / 2
                else samples[1]
            ranked.add(RankedNode(key, delay, samples.size, method))
        }
        return Recommendation(ranked.sortedWith(compareByDescending<RankedNode> {
            it.successfulSamples
        }.thenBy { it.medianMs }.thenBy { it.serverId }),
            unavailable.sorted(), (eligible - measured).sorted())
    }

    fun reviewProtocols(eligibleProfiles: List<Profile>, observations: List<Observation>,
        measurements: List<ProfileLatency>, networkGeneration: String,
        nowMs: Long): ProtocolReview {
        context(networkGeneration, nowMs, eligibleProfiles.size,
            observations.size, measurements.size)
        val profiles = linkedMapOf<String, Profile>()
        for (value in eligibleProfiles) {
            val validated = profile(value)
            if (profiles.put(validated.serverId, validated) != null)
                throw ApiError("Ambiguous active protocol profile")
        }
        val statuses = profiles.keys.associateWith { Health.NOT_CHECKED }.toMutableMap()
        val seen = mutableSetOf<Profile>()
        for (item in observations) {
            val key = profile(item.profile)
            if (!seen.add(key) || item.state in setOf(Health.NOT_CHECKED, Health.STALE) ||
                !generation(item.networkGeneration) || item.completedAtMs < 0)
                throw ApiError("Invalid or duplicate protocol observation")
            if (profiles[key.serverId] != key || item.networkGeneration != networkGeneration)
                continue
            statuses[key.serverId] = if (fresh(item.completedAtMs, nowMs)) item.state
                else Health.STALE
        }
        val latencySeen = mutableSetOf<Profile>()
        val bound = mutableListOf<Measurement>()
        for (item in measurements) {
            val key = profile(item.profile)
            if (!latencySeen.add(key) || item.measurement.serverId != key.serverId)
                throw ApiError("Invalid or duplicate profile latency")
            if (profiles[key.serverId] == key) bound.add(item.measurement)
        }
        // Never allow ICMP/TCP reachability or handshake alone to win a
        // verified recommendation. If nothing is verified, return no winner.
        val verified = statuses.filterValues { it == Health.DATA_PATH_VERIFIED }.keys.toList()
        return ProtocolReview(profiles.keys.sorted().associate {
            profiles.getValue(it) to statuses.getValue(it)
        }, recommend(verified, bound, Method.AUTHENTICATED_PROBE,
            networkGeneration, nowMs))
    }
}
