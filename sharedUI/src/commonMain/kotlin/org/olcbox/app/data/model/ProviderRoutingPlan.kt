package org.olcbox.app.data.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class RouteAction {
    @SerialName("block") Block,
    @SerialName("proxy") Proxy,
    @SerialName("direct") Direct;

    companion object {
        /** An absent or unrecognised order keeps the behaviour of older profiles. */
        fun parseOrder(value: String): List<RouteAction> {
            val order = value.lowercase().split('-').map { part ->
                entries.firstOrNull { it.name.lowercase() == part.trim() } ?: return emptyList()
            }.distinct()
            return order.takeIf { it.size == entries.size }.orEmpty()
        }
    }
}

/**
 * What a provider's routing profile asks of this app, as far as the app can
 * follow it. The profile's own sets are never fetched: a set is known by its
 * name, and what the app has no list for is only counted in [dropped].
 *
 * It is kept with the list and combined with the user's own routing at the
 * start of the tunnel (see `withProviderPlan`). It never names Global: a null
 * [mode] means the user's own mode stays.
 */
@Serializable
data class ProviderRoutingPlan(
    @SerialName("mode")
    val mode: RoutingMode? = null,
    /** Rules to send direct, each in `RoutingRule.text`'s spelling, in the profile's order. */
    @SerialName("direct")
    val direct: List<String> = emptyList(),
    /** Rules to send through the tunnel, in the same spelling. */
    @SerialName("tunnel")
    val tunnel: List<String> = emptyList(),
    /** How many items of the profile's six lists the plan does not carry. */
    @SerialName("dropped")
    val dropped: Int = 0,
    @SerialName("block")
    val block: List<String> = emptyList(),
    @SerialName("order")
    val order: List<RouteAction> = emptyList()
) {
    /** Bounded the way the reader bounds it, so that stored data cannot grow past it. */
    fun normalized(): ProviderRoutingPlan = copy(
        direct = direct.map { it.trim() }.filter { it.isNotEmpty() }.distinct().take(MAX_RULES),
        tunnel = tunnel.map { it.trim() }.filter { it.isNotEmpty() }.distinct().take(MAX_RULES),
        block = block.map { it.trim() }.filter { it.isNotEmpty() }.distinct().take(MAX_RULES),
        order = order.distinct().takeIf { it.size == RouteAction.entries.size }.orEmpty(),
        dropped = dropped.coerceAtLeast(0)
    )

    /** Asks for nothing and drops nothing: not worth keeping. */
    fun isEmpty(): Boolean = mode == null && direct.isEmpty() && tunnel.isEmpty() && block.isEmpty() && dropped == 0

    companion object {
        /** The most rules of each kind a plan carries. */
        const val MAX_RULES = 100
    }
}
