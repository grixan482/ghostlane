package org.olcbox.app.net

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.olcbox.app.data.datasource.SellerRouting
import org.olcbox.app.data.datasource.sellerRouting
import org.olcbox.app.data.model.LocationBundleV4
import org.olcbox.app.data.model.LocationEntry
import org.olcbox.app.data.model.LocationMetadata
import org.olcbox.app.data.model.ProviderRoutingPlan
import org.olcbox.app.data.model.RoutingMode
import org.olcbox.app.data.model.RoutingSettings
import org.olcbox.app.data.model.SubscriptionMetadata
import org.olcbox.app.data.model.withProviderPlan
import org.olcbox.app.net.core.CoreInbound
import org.olcbox.app.net.core.CoreRoomFront
import org.olcbox.app.ui.components.providerRoutingCard
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** From the HTTPS header to the first matching traffic and DNS rules. */
class ProviderRoutingOrderTest {
    @OptIn(ExperimentalEncodingApi::class)
    private fun read(profile: String): ProviderRoutingPlan {
        val link = "happ://routing/onadd/" + Base64.Default.encode(profile.encodeToByteArray())
        val result = sellerRouting({ if (it == "routing") link else null }, secure = true)
        return (result as SellerRouting.Plan).plan
    }

    private fun overlapping(order: String) = read(
        """{"RouteOrder":"$order",
            "DirectSites":["domain:site.example"],"DirectIp":["203.0.113.0/24"],
            "ProxySites":["pay.site.example"],"ProxyIp":["203.0.113.128/25"],
            "BlockSites":["ads.pay.site.example"],"BlockIp":["203.0.113.192/26"]}"""
    )

    private fun RoutingSettings.rules() = toRules("/unused", DirectDns.Placeholder)
    private fun config(rules: Routing.Rules) = Json.parseToJsonElement(
        XrayConfig.buildIosCore(IosCoreFixtures.spec(IosCoreLine.RealityVision), IosCoreFixtures.login, rules)
    ).jsonObject

    private fun JsonObject.value(key: String) = getValue(key).jsonPrimitive.content
    private fun JsonObject.objects(key: String) = getValue(key).jsonArray.map { it.jsonObject }
    private fun JsonObject.routes() = getValue("routing").jsonObject.objects("rules")
    private fun JsonObject.dns() = objects("outbounds").single { it.value("tag") == "dns-out" }
        .getValue("settings").jsonObject.objects("rules").filter { "domain" in it }

    @Test fun everyOrderIsUsedForBothDomainsAndPrefixes() {
        val tags = mapOf("proxy" to "out", "direct" to "direct", "block" to "block")
        for (order in listOf(
            "block-proxy-direct", "block-direct-proxy", "proxy-direct-block",
            "proxy-block-direct", "direct-proxy-block", "direct-block-proxy"
        )) {
            val rules = RoutingSettings().withProviderPlan(overlapping(order), on = true).rules()
            val config = config(rules)
            assertEquals(emptyList(), XrayRustSurface.violations(config))
            val expected = order.split('-').map { tags.getValue(it) }
            val routes = config.routes().drop(3) // DNS interception, direct DNS and private networks.
            for (field in listOf("domain", "ip")) {
                assertEquals(expected, routes.filter { field in it }.map { it.value("outboundTag") }, order)
            }
            val dns = config.dns()
            val actions = expected.flatMap { tag ->
                when (tag) {
                    "block" -> listOf("return")
                    "direct" -> listOf("direct")
                    else -> if (expected.last() == tag) emptyList() else listOf("forward", "hijack")
                }
            }
            assertEquals(actions, dns.map { it.value("action") }, order)
            assertEquals("5", dns.single { it.value("action") == "return" }.value("rCode"))
            assertEquals("blackhole", config.objects("outbounds").single { it.value("tag") == "block" }.value("protocol"))
        }
    }

    @Test fun personalExceptionsPrecedeTheProviderEvenAfterStorageAndOnIos() {
        val own = RoutingSettings(tunnelRules = listOf("shop.site.example", "203.0.113.250/32"))
        val bundle = LocationBundleV4(routing = own)
        val metadata = SubscriptionMetadata(routing = overlapping("direct-block-proxy"))
        val saved = Json.encodeToString(SubscriptionMetadata.serializer(), metadata)
        val restored = Json.decodeFromString(SubscriptionMetadata.serializer(), saved).normalized()
        assertEquals(metadata.routing, restored.routing)
        val url = "https://example.org/list"
        val entry = LocationEntry(storageId = "s1", subscriptionUrl = url, metadata = LocationMetadata(subscription = restored))
        val rules = IosRouting(bundle, entry).rules
        val config = config(rules)
        val routes = config.routes().drop(3)
        assertEquals(listOf("out", "out", "direct", "direct"), routes.take(4).map { it.value("outboundTag") })
        assertEquals("""["domain:shop.site.example"]""", routes[0]["domain"].toString())
        assertEquals("""["203.0.113.250/32"]""", routes[1]["ip"].toString())
        assertEquals(listOf("forward", "hijack", "direct", "return"), config.dns().map { it.value("action") })
        assertEquals(routes[0]["domain"], config.dns().first()["domain"])
        assertEquals(2, bundle.providerRoutingCard(entry, IosRouting.modes)?.block)
        assertEquals(OlcrtcDirectRules.NONE, OlcrtcDirectRules.customOnly(rules.custom))
        val off = bundle.copy(settings = bundle.settings.withProviderRouting(url, on = false))
        assertEquals(Routing.Global, IosCore.effective(IosRouting(off, entry).rules))
    }

    @Test fun aBlockAloneNeverEnablesDirectDnsOrPrivateBypass() {
        val plan = read("""{"RouteOrder":"block-direct-proxy","BlockSites":["ads.example","geosite:ads"]}""")
        assertEquals(1, plan.dropped)
        val settings = RoutingSettings().withProviderPlan(plan, on = true)
        assertTrue(settings.needsRules)
        val rules = settings.toRules("/unused", DirectDns.System)
        val config = config(rules)
        assertFalse("servers" in config.getValue("dns").jsonObject)
        assertEquals(listOf("dns-out", "block"), config.routes().map { it.value("outboundTag") })
        assertEquals("return", config.dns().single().value("action"))
        assertEquals(OlcrtcDirectRules.NONE, OlcrtcDirectRules.customOnly(rules.custom))
    }

    @Test fun duplicateEntriesGoToTheFirstGroupAndBadOrdersKeepLegacyBehaviour() {
        val lists = """"DirectSites":["a.example"],"ProxySites":["a.example"],"BlockSites":["a.example"]"""
        val direct = read("""{"RouteOrder":"direct-proxy-block",$lists}""")
        assertEquals(listOf("a.example"), direct.direct)
        assertTrue(direct.tunnel.isEmpty() && direct.block.isEmpty())
        val block = read("""{"RouteOrder":"block-proxy-direct",$lists}""")
        assertEquals(listOf("a.example"), block.block)
        assertTrue(block.tunnel.isEmpty() && block.direct.isEmpty())
        for (field in listOf("", """"RouteOrder":{},""", """"RouteOrder":"direct-unknown-proxy",""")) {
            val legacy = read("""{$field$lists}""")
            assertTrue(legacy.direct.isEmpty() && legacy.block.isEmpty() && legacy.order.isEmpty())
            assertEquals(listOf("a.example"), legacy.tunnel)
            assertEquals(1, legacy.dropped)
        }
    }

    @Test fun repeatedGroupsAreReadOnceAndTheCapCannotTurnABlockIntoADirectRule() {
        val items = (0..ProviderRoutingPlan.MAX_RULES).joinToString(",") { "\"ads$it.example\"" }
        val last = "ads${ProviderRoutingPlan.MAX_RULES}.example"
        val plan = read(
            """{"routeOrder":"block-block-direct-proxy","BlockSites":[$items],"DirectSites":["$last"]}"""
        )
        assertEquals(3, plan.order.size)
        assertEquals(ProviderRoutingPlan.MAX_RULES, plan.block.size)
        assertTrue(plan.direct.isEmpty())
        assertEquals(1, plan.dropped)
    }

    @Test fun aMobileRoomGetsOrderedGroupsAndOlderClientsReadTheSameBypasses() = runTest {
        val plan = read(
            """{"RouteOrder":"proxy-block-direct","ProxySites":["pay.example.org"],
                "BlockSites":["ads.example.org"],"DirectSites":["example.org","legacy.test"]}"""
        )
        val rules = RoutingSettings().withProviderPlan(plan, on = true).rules()
        val text = OlcrtcDirectRules.forMobile(rules)
        assertEquals(
            "#@olc-v1 [proxy]\n#@olc-v1 domain:pay.example.org\n" +
                "#@olc-v1 [block]\n#@olc-v1 domain:ads.example.org\n" +
                "#@olc-v1 [direct]\n#@olc-v1 domain:example.org\n#@olc-v1 domain:legacy.test\n" +
                "domain:legacy.test\n",
            text
        )
        assertEquals(OlcrtcDirectRules.forRouting(rules), text.lines().filterNot { it.startsWith('#') }.joinToString("\n"))
        assertEquals("", OlcrtcDirectRules.forMobile(Routing.Global))
        val own = RoutingSettings(directRules = listOf("own.example"))
        assertEquals("domain:own.example\n", OlcrtcDirectRules.forMobile(own.rules()))
    }

    @Test fun aMobileRoomKeepsOrderedExceptionsWhenNoLegacyBypassSurvives() = runTest {
        val plan = read(
            """{"RouteOrder":"proxy-direct-block",
                "ProxySites":["pay.example.org"],"DirectSites":["example.org"],
                "ProxyIp":["203.0.113.128/25"],"DirectIp":["203.0.113.0/24"]}"""
        )
        val rules = RoutingSettings().withProviderPlan(plan, on = true).rules()
        assertEquals(OlcrtcDirectRules.NONE, OlcrtcDirectRules.forRouting(rules))
        assertEquals(
            "#@olc-v1 [proxy]\n#@olc-v1 domain:pay.example.org\n#@olc-v1 203.0.113.128/25\n" +
                "#@olc-v1 [direct]\n#@olc-v1 domain:example.org\n#@olc-v1 203.0.113.0/24\n",
            OlcrtcDirectRules.forMobile(rules)
        )
    }

    @Test fun aMobileRoomWithOnlyTunnelRulesStillNeedsNoList() = runTest {
        val rules = RoutingSettings(tunnelRules = listOf("pay.example.org")).rules()
        assertEquals(OlcrtcDirectRules.NONE, OlcrtcDirectRules.forMobile(rules))
    }

    @Test fun aMobileRoomResetsToDirectBeforeTheBundledLists() = runTest {
        val plan = read("""{"RouteOrder":"direct-proxy-block","BlockSites":["ads.example.ru"]}""")
        val rules = RoutingSettings(mode = RoutingMode.BypassRussia).withProviderPlan(plan, on = true).rules()
        val text = OlcrtcDirectRules.forMobile(rules)
        assertTrue(text.startsWith("#@olc-v1 [direct]\n#@olc-v1 ${XrayConfig.PRIVATE_RANGES.first()}\n"))
        assertTrue("#@olc-v1 [block]\n#@olc-v1 domain:ads.example.ru\n#@olc-v1 [direct]\n" in text)
        assertTrue("domain:ru" in text.lines())
        val blockOnly = RoutingSettings().withProviderPlan(plan, on = true).rules()
        assertEquals("#@olc-v1 [block]\n#@olc-v1 domain:ads.example.ru\n", OlcrtcDirectRules.forMobile(blockOnly))
    }

    @Test fun aRoomWithACoreAppliesTheOrderBeforeTheRegion() {
        val rules = RoutingSettings(mode = RoutingMode.BypassRussia)
            .withProviderPlan(overlapping("proxy-block-direct"), on = true).rules()
        val room = CoreRoomFront.build(
            CoreInbound.Plan(CoreInbound.Proxy(10808)), IosCoreFixtures.login, rules, IosCoreFixtures.lists
        )
        val config = Json.parseToJsonElement(room).jsonObject
        val names = config.routes().filter { "domain" in it }
        assertEquals(listOf("room", "block", "direct", "direct"), names.map { it.value("outboundTag") })
        assertEquals("room", config.dns().first().value("outboundTag"))
        assertEquals(OlcrtcDirectRules.NONE, OlcrtcDirectRules.customOnly(rules.custom))
        val directFirst = RoutingSettings().withProviderPlan(overlapping("direct-proxy-block"), on = true)
        assertEquals("domain:site.example\n203.0.113.0/24\n", OlcrtcDirectRules.customOnly(directFirst.rules().custom))
    }
}
