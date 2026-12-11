package dev.vaultlens.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.vaultlens.WorkbenchViewModel
import dev.vaultlens.model.CaseRecord
import dev.vaultlens.model.Finding
import dev.vaultlens.model.PolicyProfile
import dev.vaultlens.model.Severity

private data class TabItem(val label: String, val icon: ImageVector)

private val TABS = listOf(
    TabItem("Fälle", Icons.Filled.Folder),
    TabItem("Geräte", Icons.Filled.Usb),
    TabItem("Analyse", Icons.Filled.Search),
    TabItem("PDF", Icons.Filled.PictureAsPdf),
    TabItem("Export", Icons.Filled.Share)
)

@Composable
fun LockScreen(
    initializing: Boolean,
    working: Boolean,
    message: String?,
    onUnlock: (CharArray) -> Unit
) {
    var passphrase by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text("VaultLens", style = MaterialTheme.typography.headlineLarge)
        Text(
            "Offline-Forensik-Workbench · Dual-Key-Tresor",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(24.dp))
        Text(
            if (initializing) "Neuen Tresor einrichten" else "Tresor entsperren",
            style = MaterialTheme.typography.titleMedium
        )
        Text(
            "Bei der Einrichtung wird im Android-Keystore ein AES-256-Schlüssel erzeugt und mit " +
                "deiner Passphrase über Argon2id kombiniert. Beides zusammen ergibt den Master-Key – " +
                "eines allein genügt nicht.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(16.dp))
        OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = { Text("Passphrase") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(16.dp))
        Button(
            onClick = { onUnlock(passphrase.toCharArray()) },
            enabled = !working && passphrase.length >= 8,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (initializing) "Tresor einrichten" else "Mit Biometrie entsperren")
        }
        if (working) {
            Spacer(Modifier.height(12.dp))
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        message?.let {
            Spacer(Modifier.height(12.dp))
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(8.dp))
        Text(
            "Hinweis: Passphrase mindestens 8 Zeichen. Sie wird nirgends gespeichert und ist nicht " +
                "wiederherstellbar – ohne sie bleibt der Tresor dauerhaft verschlossen.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WorkbenchShell(onLock: () -> Unit) {
    val viewModel: WorkbenchViewModel = viewModel()
    var tab by remember { mutableStateOf(0) }

    LaunchedEffect(Unit) { viewModel.refresh() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("VaultLens") },
                actions = {
                    IconButton(onClick = onLock) {
                        Icon(Icons.Filled.Lock, contentDescription = "Tresor sperren")
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                TABS.forEachIndexed { index, item ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = { tab = index },
                        icon = { Icon(item.icon, contentDescription = item.label) },
                        label = { Text(item.label) }
                    )
                }
            }
        }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).fillMaxSize()) {
            StatusStrip(viewModel)
            Box(modifier = Modifier.fillMaxSize()) {
                when (tab) {
                    0 -> CasesPane(viewModel)
                    1 -> DevicesPane(viewModel)
                    2 -> AnalysisPane(viewModel)
                    3 -> PdfPane(viewModel)
                    else -> ExportPane(viewModel)
                }
            }
        }
    }
}

@Composable
private fun StatusStrip(viewModel: WorkbenchViewModel) {
    Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)) {
        if (viewModel.busy) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(4.dp))
        }
        Text(
            viewModel.statusMessage,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        HorizontalDivider(modifier = Modifier.padding(top = 6.dp))
    }
}

@Composable
private fun CasesPane(viewModel: WorkbenchViewModel) {
    var title by remember { mutableStateOf("") }
    var profile by remember { mutableStateOf(PolicyProfile.FORENSIC_STRICT) }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Text("Fälle", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = title,
            onValueChange = { title = it },
            label = { Text("Neuer Fall – Titel") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PolicyProfile.entries.forEach { candidate ->
                FilterChip(
                    selected = profile == candidate,
                    onClick = { profile = candidate },
                    label = { Text(candidate.name.replace('_', ' ')) }
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = {
                viewModel.createCase(title, profile)
                title = ""
            },
            enabled = title.isNotBlank()
        ) {
            Icon(Icons.Filled.Add, contentDescription = null)
            Spacer(Modifier.width(6.dp))
            Text("Fall anlegen")
        }

        Spacer(Modifier.height(16.dp))
        if (viewModel.cases.isEmpty()) {
            Text(
                "Noch keine Fälle. Fall anlegen, dann unter 'Analyse' Beweismittel importieren.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(viewModel.cases, key = { it.caseId }) { record ->
                    CaseCard(record, record.caseId == viewModel.selectedCase?.caseId) {
                        viewModel.selectCase(record)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CaseCard(record: CaseRecord, selected: Boolean, onClick: () -> Unit) {
    Card(
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = if (selected) MaterialTheme.colorScheme.primaryContainer
            else MaterialTheme.colorScheme.surfaceVariant
        )
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(record.title, style = MaterialTheme.typography.titleMedium)
            Text(
                "${record.policyProfile.name} · ${record.createdUtc}",
                style = MaterialTheme.typography.bodySmall
            )
            Text(record.caseId, style = MaterialTheme.typography.labelSmall)
        }
    }
}

@Composable
private fun AnalysisPane(viewModel: WorkbenchViewModel) {
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) viewModel.importUri(uri)
    }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Text("Tiefenanalyse", style = MaterialTheme.typography.titleLarge)
        Text(
            "Datei wird kopiert, gehasht und analysiert. Das Original bleibt unverändert.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { picker.launch(arrayOf("*/*")) }, enabled = viewModel.selectedCase != null) {
                Text("Datei importieren")
            }
            Button(onClick = { viewModel.refresh() }) { Text("Aktualisieren") }
        }

        Spacer(Modifier.height(12.dp))
        if (viewModel.evidence.isEmpty()) {
            Text(
                "Keine Beweismittel im gewählten Fall.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(viewModel.evidence, key = { it.itemId }) { item ->
                    val itemFindings = viewModel.findings.filter { it.itemId == item.itemId }
                    EvidenceCard(
                        name = item.originalName,
                        subtitle = "${item.detectedMime} · ${item.sizeBytes} Byte · SHA-256 ${item.sha256Hex.take(16)}…",
                        findings = itemFindings
                    )
                }
            }
        }
    }
}

@Composable
private fun EvidenceCard(name: String, subtitle: String, findings: List<Finding>) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(name, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = MaterialTheme.typography.labelSmall)
            Spacer(Modifier.height(6.dp))
            findings.take(12).forEach { finding ->
                Text(
                    "• [${finding.severity.name}] ${finding.engine.name}: ${finding.summary}",
                    style = MaterialTheme.typography.bodySmall,
                    color = when (finding.severity) {
                        Severity.CRITICAL, Severity.HIGH -> MaterialTheme.colorScheme.error
                        else -> MaterialTheme.colorScheme.onSurface
                    }
                )
            }
        }
    }
}

@Composable
private fun ExportPane(viewModel: WorkbenchViewModel) {
    Column(modifier = Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState())) {
        Text("Export & Provenance", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "Erzeugt ein mit Ed25519 signiertes Fall-Manifest, die Audit-Kette als JSONL, " +
                "CASE/UCO-JSON sowie ein STIX-2.1-Bundle. Alle Dateien bleiben lokal.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(12.dp))
        Button(onClick = { viewModel.exportCase() }, enabled = viewModel.selectedCase != null) {
            Text("Fall exportieren")
        }
        Spacer(Modifier.height(16.dp))
        Text("Audit-Protokoll (Auszug)", style = MaterialTheme.typography.titleMedium)
        if (viewModel.activity.isEmpty()) {
            Text("Noch keine Einträge.", style = MaterialTheme.typography.bodySmall)
        } else {
            viewModel.activity.forEach { line ->
                Text(line, style = MaterialTheme.typography.bodySmall)
            }
        }
        Spacer(Modifier.height(16.dp))
        HorizontalDivider()
        Spacer(Modifier.height(12.dp))
        DiagnosticsSection(viewModel)
    }
}

@Composable
private fun DiagnosticsSection(viewModel: WorkbenchViewModel) {
    Text("On-Device-Diagnose (S9)", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(6.dp))
    Button(onClick = { viewModel.runDiagnostics() }) { Text("Diagnose starten") }
    Spacer(Modifier.height(8.dp))
    viewModel.diagnostics.forEach { line ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (line.ok) "✓" else "✗",
                color = if (line.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
            )
            Spacer(Modifier.width(6.dp))
            Column {
                Text(line.label, style = MaterialTheme.typography.bodyMedium)
                Text(line.detail, style = MaterialTheme.typography.labelSmall)
            }
        }
        Spacer(Modifier.height(4.dp))
    }
}
