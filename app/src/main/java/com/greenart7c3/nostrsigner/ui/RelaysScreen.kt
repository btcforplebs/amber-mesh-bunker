package com.greenart7c3.nostrsigner.ui

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavController
import com.greenart7c3.nostrsigner.BuildFlavorChecker
import com.greenart7c3.nostrsigner.LocalPreferences
import com.greenart7c3.nostrsigner.commonsui.Res
import com.greenart7c3.nostrsigner.commonsui.active_relays
import com.greenart7c3.nostrsigner.commonsui.d_local_bunker_port
import com.greenart7c3.nostrsigner.commonsui.d_local_bunker_port_in_use
import com.greenart7c3.nostrsigner.commonsui.d_local_bunker_port_invalid
import com.greenart7c3.nostrsigner.commonsui.d_local_bunker_server
import com.greenart7c3.nostrsigner.commonsui.d_local_bunker_server_sub
import com.greenart7c3.nostrsigner.commonsui.d_saved
import com.greenart7c3.nostrsigner.commonsui.default_profile_relays
import com.greenart7c3.nostrsigner.commonsui.fips_bunker
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_forget
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_meet_link_down
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_meet_link_up
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_meet_link_up_rtt
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_meet_none
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_meet_searching
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_problem
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_running
import com.greenart7c3.nostrsigner.commonsui.fips_bunker_sub
import com.greenart7c3.nostrsigner.commonsui.relay_trust_score
import com.greenart7c3.nostrsigner.commonsui.relay_trust_score_description
import com.greenart7c3.nostrsigner.commonsui.save
import com.greenart7c3.nostrsigner.fips.FipsBunkerState
import com.greenart7c3.nostrsigner.fips.FipsMeetLink
import com.greenart7c3.nostrsigner.fips.FipsMeetState
import com.greenart7c3.nostrsigner.fips.FipsMeetStatus
import com.greenart7c3.nostrsigner.service.TrustScoreService
import com.greenart7c3.nostrsigner.ui.components.AmberButton
import com.greenart7c3.nostrsigner.ui.navigation.Route
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.stringResource

@Composable
fun RelaysScreen(
    navController: NavController,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val settingsStore = LocalSettingsStore.current
    val scope = rememberCoroutineScope()
    var trustScoreEnabled by remember { mutableStateOf(settingsStore.settings.trustScoreEnabled) }

    fun setTrustScoreEnabled(enabled: Boolean) {
        trustScoreEnabled = enabled
        settingsStore.settings = settingsStore.settings.copy(trustScoreEnabled = enabled)
        if (!enabled) {
            TrustScoreService.clearCache()
        }
        scope.launch(Dispatchers.IO) {
            LocalPreferences.saveSettingsToEncryptedStorage(context, settingsStore.settings)
        }
    }

    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        AmberButton(
            text = stringResource(Res.string.active_relays),
            onClick = {
                navController.navigate(Route.ActiveRelays.route)
            },
        )

        AmberButton(
            text = stringResource(Res.string.default_profile_relays),
            onClick = {
                navController.navigate(Route.DefaultProfileRelaysScreen.route)
            },
        )

        if (!BuildFlavorChecker.isOfflineFlavor()) {
            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        setTrustScoreEnabled(!trustScoreEnabled)
                    }
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(text = stringResource(Res.string.relay_trust_score))
                    Text(
                        text = stringResource(Res.string.relay_trust_score_description),
                        style = MaterialTheme.typography.bodySmall,
                        color = Color.Gray,
                    )
                }
                Switch(
                    checked = trustScoreEnabled,
                    onCheckedChange = { enabled ->
                        setTrustScoreEnabled(enabled)
                    },
                )
            }

            LocalBunkerServerSettings()

            if (LocalFipsBunker.current.isAvailable) FipsBunkerSettings()
        }
    }
}

@Composable
private fun ColumnScope.LocalBunkerServerSettings() {
    val localBunkerRelay = LocalBunkerRelay.current
    val settingsStore = LocalSettingsStore.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var enabled by remember { mutableStateOf(settingsStore.settings.localBunkerServer) }
    var port by remember { mutableIntStateOf(localBunkerRelay.port()) }
    var portText by remember { mutableStateOf(port.toString()) }
    val invalidPort = stringResource(Res.string.d_local_bunker_port_invalid)
    val portInUse = stringResource(Res.string.d_local_bunker_port_in_use)
    val saved = stringResource(Res.string.d_saved)

    fun setEnabled(value: Boolean) {
        enabled = value
        settingsStore.settings = settingsStore.settings.copy(localBunkerServer = value)
        scope.launch(Dispatchers.IO) {
            LocalPreferences.saveSettingsToEncryptedStorage(context, settingsStore.settings)
            localBunkerRelay.applySetting()
        }
    }

    fun savePort() {
        val newPort = portText.toIntOrNull()
        if (newPort == null || newPort !in 1024..65535) {
            Toast.makeText(context, invalidPort, Toast.LENGTH_SHORT).show()
            return
        }
        scope.launch(Dispatchers.IO) {
            val applied = localBunkerRelay.changePort(newPort)
            withContext(Dispatchers.Main) {
                if (applied) port = newPort else portText = port.toString()
                Toast.makeText(context, if (applied) saved else portInUse, Toast.LENGTH_SHORT).show()
            }
        }
    }

    LocalBunkerServerSwitch(
        enabled = enabled,
        port = port,
        onEnabledChange = ::setEnabled,
    )
    LocalBunkerPortField(
        portText = portText,
        onPortTextChange = { portText = it.filter(Char::isDigit).take(5) },
        onSave = ::savePort,
    )
}

@Composable
private fun LocalBunkerServerSwitch(
    enabled: Boolean,
    port: Int,
    onEnabledChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .clickable { onEnabledChange(!enabled) }
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = stringResource(Res.string.d_local_bunker_server))
            Text(
                text = stringResource(Res.string.d_local_bunker_server_sub, port),
                style = MaterialTheme.typography.bodySmall,
                color = Color.Gray,
            )
        }
        Switch(
            checked = enabled,
            onCheckedChange = onEnabledChange,
        )
    }
}

@Composable
private fun LocalBunkerPortField(
    portText: String,
    onPortTextChange: (String) -> Unit,
    onSave: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier.padding(horizontal = 8.dp),
    ) {
        OutlinedTextField(
            value = portText,
            onValueChange = onPortTextChange,
            label = { Text(stringResource(Res.string.d_local_bunker_port)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
            modifier = Modifier.weight(2f),
        )
        AmberButton(
            modifier = Modifier.weight(1f),
            text = stringResource(Res.string.save),
            onClick = onSave,
        )
    }
}

@Composable
private fun FipsBunkerSettings() {
    val fipsBunker = LocalFipsBunker.current
    val scope = rememberCoroutineScope()
    val state by fipsBunker.state.collectAsStateWithLifecycle()

    Column {
        Row(
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clickable { scope.launch(Dispatchers.IO) { fipsBunker.setEnabled(!state.enabled) } }
                .padding(horizontal = 8.dp, vertical = 4.dp),
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(text = stringResource(Res.string.fips_bunker))
                Text(
                    text = fipsBunkerStatusText(state),
                    style = MaterialTheme.typography.bodySmall,
                    color = Color.Gray,
                )
            }
            Switch(
                checked = state.enabled,
                onCheckedChange = { enabled -> scope.launch(Dispatchers.IO) { fipsBunker.setEnabled(enabled) } },
            )
        }
        if (state.running) state.meet?.let { FipsMeetRows(it) }
        if (state.enabled || state.nodeNpub != null) {
            AmberButton(
                modifier = Modifier.padding(horizontal = 8.dp),
                text = stringResource(Res.string.fips_bunker_forget),
                onClick = { scope.launch(Dispatchers.IO) { fipsBunker.turnOffAndForgetNodeKey() } },
            )
        }
    }
}

@Composable
private fun FipsMeetRows(meet: FipsMeetStatus) {
    Column(modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
        val summary = when {
            meet.state == FipsMeetState.NO_MEETING_NODE -> stringResource(Res.string.fips_bunker_meet_none)
            meet.links.none { it.up } -> stringResource(Res.string.fips_bunker_meet_searching)
            else -> null
        }
        summary?.let { FipsMeetRowText(it) }
        meet.links.forEach { FipsMeetRowText(fipsMeetLinkText(it)) }
    }
}

@Composable
private fun FipsMeetRowText(text: String) {
    Text(text = text, style = MaterialTheme.typography.bodySmall, color = Color.Gray)
}

@Composable
private fun fipsMeetLinkText(link: FipsMeetLink): String {
    val rank = link.rank.toString()
    val node = shortNpub(link.npub)
    return when {
        !link.up -> stringResource(Res.string.fips_bunker_meet_link_down, rank, node)
        link.srttMs != null -> stringResource(Res.string.fips_bunker_meet_link_up_rtt, rank, node, link.srttMs.toString())
        else -> stringResource(Res.string.fips_bunker_meet_link_up, rank, node)
    }
}

private const val SHORT_NPUB_HEAD = 12
private const val SHORT_NPUB_TAIL = 4

private fun shortNpub(npub: String): String = "${npub.take(SHORT_NPUB_HEAD)}…${npub.takeLast(SHORT_NPUB_TAIL)}"

@Composable
private fun fipsBunkerStatusText(state: FipsBunkerState): String = when {
    state.problem != null -> stringResource(Res.string.fips_bunker_problem, state.problem.name)
    state.running && state.nodeNpub != null -> stringResource(Res.string.fips_bunker_running, state.nodeNpub)
    else -> stringResource(Res.string.fips_bunker_sub)
}
