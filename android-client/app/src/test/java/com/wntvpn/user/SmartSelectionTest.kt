package com.wntvpn.user

import org.junit.Assert.*
import org.junit.Test
import java.util.UUID
import com.wntvpn.user.SmartSelection.Profile
import com.wntvpn.user.SmartSelection.Method
import com.wntvpn.user.SmartSelection.Health
import com.wntvpn.user.SmartSelection.Measurement
import com.wntvpn.user.SmartSelection.Observation
import com.wntvpn.user.SmartSelection.ProfileLatency

class SmartSelectionTest {
    private val now = 100_000L
    private fun uid(n: Long) = UUID(0, n).toString()
    private val a = Profile(uid(1), "wireguard", uid(11))
    private val b = Profile(uid(2), "vless", uid(12))
    private val c = Profile(uid(3), "amneziawg", uid(13))

    private fun sample(p: Profile, values: List<Int?>,
        method: Method = Method.AUTHENTICATED_PROBE,
        network: String = "n1", stamp: Long = now) =
        Measurement(p.serverId, method, network, stamp, values)

    private fun observation(p: Profile, state: Health,
        network: String = "n1", stamp: Long = now) =
        Observation(p, network, stamp, state)

    private fun latency(p: Profile, delay: Int) =
        ProfileLatency(p, sample(p, List(3) { delay }))

    private fun review(profiles: List<Profile>, observations: List<Observation>,
        measurements: List<ProfileLatency>) =
        SmartSelection.reviewProtocols(profiles, observations, measurements, "n1", now)

    @Test fun prefersReliableThenMedian() {
        val result = SmartSelection.recommend(listOf(a.serverId, b.serverId, c.serverId),
            listOf(sample(a, listOf(20, 200, 21)), sample(b, listOf(30, 30, 30)),
                sample(c, listOf(1, 1, null))), Method.AUTHENTICATED_PROBE, "n1", now)
        assertEquals(a.serverId, result.best)
        assertEquals(listOf(a.serverId, b.serverId, c.serverId), result.ranked.map { it.serverId })
        assertEquals(21, result.ranked[0].medianMs)
    }

    @Test fun excludesStaleWrongNetworkAndUnauthorized() {
        val result = SmartSelection.recommend(listOf(a.serverId, b.serverId),
            listOf(sample(a, listOf(1, 1, 1), stamp = now-60_001),
                sample(b, listOf(1, 1, 1), network = "n2"),
                sample(c, listOf(1, 1, 1))), Method.AUTHENTICATED_PROBE, "n1", now)
        assertNull(result.best)
        assertEquals(listOf(a.serverId, b.serverId), result.unmeasured)
    }

    @Test fun timeoutAndFutureEvidence() {
        val result = SmartSelection.recommend(listOf(a.serverId,b.serverId,c.serverId),
            listOf(sample(a, listOf(null,null,1)), sample(c, listOf(1,1,1), stamp=now+1)),
            Method.AUTHENTICATED_PROBE,"n1",now)
        assertNull(result.best)
        assertEquals(listOf(a.serverId),result.unavailable)
        assertEquals(listOf(b.serverId,c.serverId),result.unmeasured)
    }

    @Test fun stableTieAndRounding() {
        val result = SmartSelection.recommend(listOf(b.serverId,a.serverId),
            listOf(sample(b,listOf(20,21,null)),sample(a,listOf(20,21,null))),
            Method.AUTHENTICATED_PROBE,"n1",now)
        assertEquals(a.serverId,result.best)
        assertEquals(21,result.ranked.first().medianMs)
    }

    @Test fun rejectsPortReachabilityAndHandshakeAsVerifiedConnection() {
        val result = review(listOf(a,b,c),listOf(observation(a,Health.PROBE_FAILED),
            observation(b,Health.DATA_PATH_VERIFIED),observation(c,Health.TRANSPORT_REACHABLE)),
            listOf(latency(a,10),latency(b,35),latency(c,5)))
        assertEquals(b.serverId,result.recommendation.best)
        assertEquals(Health.TRANSPORT_REACHABLE,result.statuses[c])
        assertNull(review(listOf(a),listOf(observation(a,Health.HANDSHAKE_VERIFIED)),
            listOf(latency(a,1))).recommendation.best)
    }

    @Test fun oldProfileNetworkAndStaleResultsCannotBeReused() {
        val old = a.copy(profileVersionId=uid(99))
        val result = review(listOf(a,b),listOf(observation(old,Health.DATA_PATH_VERIFIED),
            observation(b,Health.DATA_PATH_VERIFIED,network="n2"),
            observation(c,Health.DATA_PATH_VERIFIED)),
            listOf(latency(old,1),latency(b,1),latency(c,1)))
        assertNull(result.recommendation.best)
        assertEquals(mapOf(a to Health.NOT_CHECKED,b to Health.NOT_CHECKED),result.statuses)
        val stale = review(listOf(a),listOf(observation(a,Health.DATA_PATH_VERIFIED,stamp=now-60_001)),
            listOf(latency(a,1)))
        assertEquals(Health.STALE,stale.statuses[a])
        assertNull(stale.recommendation.best)
        assertNull(review(listOf(a),listOf(observation(a,Health.DATA_PATH_VERIFIED)),
            listOf(latency(old,1))).recommendation.best)
    }

    @Test fun rejectsNonComparableLatencyEvenWithVerifiedHealth() {
        val result = review(listOf(a),listOf(observation(a,Health.DATA_PATH_VERIFIED)),
            listOf(ProfileLatency(a,sample(a,listOf(1,1,1),method=Method.ICMP))))
        assertNull(result.recommendation.best)
        assertEquals(listOf(a.serverId),result.recommendation.unmeasured)
    }

    @Test fun malformedOrDuplicateEvidenceFailsClosed() {
        assertThrows(ApiError::class.java) {
            review(listOf(a,a.copy(profileVersionId=uid(99))),emptyList(),emptyList())
        }
        assertThrows(ApiError::class.java) {
            review(listOf(a),listOf(observation(a,Health.DATA_PATH_VERIFIED),
                observation(a,Health.PROBE_FAILED)),emptyList())
        }
        assertThrows(ApiError::class.java) {
            review(listOf(a),emptyList(),listOf(ProfileLatency(a,sample(b,listOf(1,1,1)))))
        }
        for (samples in listOf(listOf(0,1,1),listOf(3001,1,1),listOf(1,1))) {
            assertThrows(ApiError::class.java) {
                SmartSelection.recommend(listOf(a.serverId),listOf(sample(a,samples)),
                    Method.AUTHENTICATED_PROBE,"n1",now)
            }
        }
        assertThrows(ApiError::class.java) {
            review(listOf(a),emptyList(),listOf(latency(a,1),latency(a,2)))
        }
    }
}
