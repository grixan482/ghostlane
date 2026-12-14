package org.olcbox.app.net.core

import kotlinx.serialization.json.JsonArrayBuilder
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.olcbox.app.data.model.RouteAction
import org.olcbox.app.net.CustomRules
import org.olcbox.app.net.Routing
import org.olcbox.app.net.XrayConfig
import org.olcbox.app.net.XrayGeodata
import org.olcbox.app.net.cidrs
import org.olcbox.app.net.domains

/** What goes by the line and what goes straight out. */
object CoreRouting {
    /**
     * [routing] as the core's config builds it. Global's policy without direct or block
     * rules sends everything through the line, whatever its tunnel rules say: it is built as
     * Global, names no resolver of the network, and comes out as Global's config byte for byte.
     */
    fun effective(routing: Routing): Routing =
        if (routing is Routing.RuleBased && !routing.hasDirect && routing.custom.block.isEmpty()) {
            Routing.Global
        } else {
            routing
        }
}

/** Adding only blocks to Global must not open a local route or use the network's resolver. */
internal val Routing.RuleBased.hasDirect: Boolean
    get() = policy != Routing.Policy.Tunnel || custom.direct.isNotEmpty()

/** DNS and traffic must try the same groups in the same order. */
internal class RulePlan(rules: Routing.RuleBased, val lists: XrayGeodata.Lists?) {
    val policy = rules.policy
    val directResolver = if (rules.hasDirect) CoreDns.directResolverAddress(rules.directDns) else null
    val groups = rules.custom.groups.map { Group(it) }

    class Group(group: CustomRules.Group) {
        val action = group.action
        val names = group.rules.domains.map { "domain:$it" }
        val ips = group.rules.cidrs
        val outbound = when (action) {
            RouteAction.Direct -> "direct"
            RouteAction.Proxy -> CoreConfig.LINE
            RouteAction.Block -> "block"
        }
    }
}

internal fun JsonArrayBuilder.addRuleOutbounds(plan: RulePlan?) {
    if (plan?.directResolver != null) addJsonObject { put("tag", "direct"); put("protocol", "freedom") }
    if (plan?.groups?.any { it.action == RouteAction.Block } == true) {
        addJsonObject { put("tag", "block"); put("protocol", "blackhole") }
    }
    if (plan?.policy == Routing.Policy.BlockedOnly) {
        addBlockedOnlyDnsOutbound(requireNotNull(plan.directResolver), plan)
    } else {
        addDnsOutbound(plan?.directResolver, plan)
    }
}

/**
 * In an order that matters, as sing-box's iOS route: the system's queries
 * to the `dns` outbound, TCP and UDP, matched by inbound so dns-direct's
 * own are not caught; then, under the bypass, dns-direct's queries out
 * directly, the local network, the region's names and its addresses.
 * Everything else falls to the line. `AsIs`: no name is resolved just to try
 * the address rules against it.
 */
internal fun JsonObjectBuilder.putRouting(plan: RulePlan?) {
    putJsonObject("routing") {
        put("domainStrategy", "AsIs")
        putJsonArray("rules") {
            addJsonObject {
                put("type", "field")
                putJsonArray("inboundTag") { add(CoreInbound.TAG) }
                put("network", "tcp,udp"); put("port", 53)
                put("outboundTag", "dns-out")
            }
            if (plan?.directResolver != null) {
                addJsonObject {
                    put("type", "field")
                    putJsonArray("inboundTag") { add(CoreDns.DNS_DIRECT) }
                    put("outboundTag", "direct")
                }
                route("ip", XrayConfig.PRIVATE_RANGES, "direct")
            }
            if (plan != null) {
                // Xray ANDs fields in a rule, so names and addresses must be separate rules.
                for (group in plan.groups) {
                    route("domain", group.names, group.outbound)
                    route("ip", group.ips, group.outbound)
                }
                plan.lists?.let {
                    route("domain", it.domains, "direct")
                    route("ip", it.cidrs, "direct")
                }
            }
        }
    }
}

/** A routing rule on one field; none for an empty list: the core refuses a rule with no condition, and the config with it. */
private fun JsonArrayBuilder.route(field: String, values: List<String>, outbound: String) {
    if (values.isEmpty()) return
    addJsonObject {
        put("type", "field")
        putJsonArray(field) { values.forEach { add(it) } }
        put("outboundTag", outbound)
    }
}
