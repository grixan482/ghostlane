package org.olcbox.app.net

import org.olcbox.app.data.model.RouteAction

/**
 * A bypass region's rules in the form the olcRTC engine takes them: one rule
 * per line, `domain:`/`full:` for names and CIDR prefixes for addresses — the
 * syntax of Xray's inline lists, which is why the same files serve both
 * engines. The engine dials a matching destination itself, over the physical
 * interface, resolves a matching name on the network's own resolver, and
 * sends everything else through the room (engine `internal/route`).
 *
 * Order: the private ranges first — the local network, loopback, link-local,
 * carrier-grade NAT — then the name lists, then the region's address list. The
 * engine keeps sets and merged ranges, so the order changes nothing about what
 * matches; it only reads well in a log.
 */
object OlcrtcDirectRules {
    /** What the engine is handed under Global: no rules, everything tunnelled. */
    const val NONE = ""

    /** The Russian rules: what iOS hands the engine under Bypass Russia. */
    suspend fun text(): String = text(XrayGeodata.lists())

    /** The rules of one bypass region (`ru`, `ir`, `cn`); another region is an error. */
    suspend fun text(region: String): String = text(XrayGeodata.lists(region))

    /**
     * Mobile clients share setDirectRules. Older engines ignore the versioned
     * comments and get exactly their existing direct list. The new parser
     * evaluates the annotated groups first, then the plain fallback as direct.
     */
    suspend fun forMobile(routing: Routing): String {
        val fallback = forRouting(routing)
        if (routing !is Routing.RuleBased) return fallback
        val custom = routing.custom
        // The legacy list can lose every bypass when each has a tunnel exception.
        val hasDirect = custom.direct.isNotEmpty() || routing.policy is Routing.Policy.Bypass
        if (custom.block.isEmpty() && (custom.tunnel.isEmpty() || !hasDirect)) return fallback
        return buildString {
            fun rule(line: String) { append("#@olc-v1 ").appendLine(line) }
            if (routing.policy is Routing.Policy.Bypass) {
                rule("[direct]")
                XrayConfig.PRIVATE_RANGES.forEach { rule(it) }
            }
            for (group in custom.groups) {
                rule(when (group.action) {
                    RouteAction.Direct -> "[direct]"
                    RouteAction.Proxy -> "[proxy]"
                    RouteAction.Block -> "[block]"
                })
                engineLines(group.rules).forEach { rule(it) }
            }
            if (fallback.isNotEmpty()) {
                if (custom.groups.last().action != RouteAction.Direct) rule("[direct]")
                append(fallback)
            }
        }
    }

    /**
     * What the engine is handed for [routing]: none under Global; under a bypass its
     * region's rules with the user's own ([text] with custom rules); otherwise only
     * the user's direct rules. The engine takes "these go direct" and nothing else,
     * so under BlockedOnly a room carries everything but those — the rooms stay
     * outside that mode by design.
     */
    suspend fun forRouting(routing: Routing): String = when (routing) {
        Routing.Global -> NONE
        is Routing.RuleBased -> when (val policy = routing.policy) {
            is Routing.Policy.Bypass -> text(XrayGeodata.lists(policy.region), routing.custom)
            Routing.Policy.Tunnel, Routing.Policy.BlockedOnly -> customOnly(routing.custom)
        }
    }

    /** A direct-only engine cannot carve a subdomain or subnet out of a broader bypass.
     * Omit that bypass when an earlier group needs the exception. Blocks go through the
     * room since the engine has no way to reject a connection.
     */
    private fun CustomRules.bypasses(): List<RoutingRule> {
        val excluded = mutableListOf<RoutingRule>()
        val bypasses = mutableListOf<RoutingRule>()
        for (group in groups) {
            if (group.action == RouteAction.Direct) {
                bypasses += group.rules.filter { rule -> excluded.none { overlaps(rule, it) } }
            } else {
                excluded += group.rules
            }
        }
        return bypasses
    }

    private fun overlaps(a: RoutingRule, b: RoutingRule): Boolean = when {
        a is RoutingRule.Domain && b is RoutingRule.Domain ->
            a.name == b.name || a.name.endsWith(".${b.name}") || b.name.endsWith(".${a.name}")
        a is RoutingRule.Cidr && b is RoutingRule.Cidr -> a.isWithin(b) || b.isWithin(a)
        else -> false
    }

    fun customOnly(custom: CustomRules): String =
        engineLines(custom.bypasses()).takeIf { it.isNotEmpty() }?.joinToString("\n", postfix = "\n") ?: NONE

    /**
     * A region's rules with the user's own: their direct rules added, and the region's
     * names equal to or under one of their tunnel domains left out. The engine has no
     * rule that sends a name into the room, so a tunnel rule can only take away a
     * region entry; a name under a whole-TLD entry (`domain:ru`) stays direct in rooms.
     */
    fun text(lists: XrayGeodata.Lists, custom: CustomRules): String {
        val tunnel = custom.tunnel.domains + custom.block.domains
        fun carved(rule: String): Boolean {
            val name = rule.substringAfter(':')
            return tunnel.any { name == it || name.endsWith(".$it") }
        }
        return (
            XrayConfig.PRIVATE_RANGES + engineLines(custom.bypasses()) +
                lists.domains.filter { engineTakes(it) && !carved(it) } + lists.cidrs
            ).joinToString("\n", postfix = "\n")
    }

    /** The user's rules in the engine's syntax: `domain:` for a name, the prefix for an address. */
    private fun engineLines(rules: List<RoutingRule>): List<String> =
        rules.domains.map { "domain:$it" } + rules.cidrs

    /**
     * Only the shapes `internal/route` parses: names by `domain:` or `full:`,
     * addresses and prefixes. Xray's lists may also carry `keyword:` and
     * `regexp:`, which the engine refuses, and with them the whole start; the
     * names they describe ride the tunnel. Today that is three lines of
     * v2fly's `cn` and none of `ru` or `ir`.
     */
    fun text(lists: XrayGeodata.Lists): String =
        (XrayConfig.PRIVATE_RANGES + lists.domains.filter(::engineTakes) + lists.cidrs)
            .joinToString("\n", postfix = "\n")

    private fun engineTakes(rule: String): Boolean =
        rule.startsWith("domain:") || rule.startsWith("full:")
}
