// EDRConsole.java
//
// The Capstone EDR console. Replaces running EDRServerGui + injector.exe by
// hand: CapstoneEDR.exe (the launcher) starts this console elevated, and the
// console then
//   1. listens for alerts from injected processes on 127.0.0.1:9999 (same
//      wire protocol and Allow/Kill/timeout logic as EDRServerGui.java),
//   2. watches for new processes whose program name is on the user's watch
//      list and runs the existing, tested injector.exe against each one, and
//   3. lets the user edit the protected folders and watch list in a
//      Configuration tab instead of on the injector's command line.
//
// Settings are saved to %APPDATA%\CapstoneEDR\config.properties.
//
// Build:  javac EDRConsole.java && jar cfe EDRConsole.jar EDRConsole *.class
// Run:    via CapstoneEDR.exe (needs admin rights to inject), or for testing
//         java EDRConsole

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

public class EDRConsole extends JFrame {

    private static final int PORT = 9999;

    // Matches the 2-minute decision timeout in ipc_common.cpp, plus a small
    // margin, so the GUI never outlives the C++ side's own fail-closed wait.
    private static final long DECISION_TIMEOUT_SECONDS = 130;

    // How often the process watcher looks for newly started programs.
    private static final long WATCH_INTERVAL_MS = 1000;

    // Programs the console refuses to inject into even if the user adds them
    // to the watch list. Injecting into core Windows processes can crash or
    // hang the whole machine, and injecting into the EDR's own processes
    // would make it block itself.
    private static final Set<String> NEVER_INJECT = new HashSet<>(Arrays.asList(
        "system", "smss", "csrss", "wininit", "winlogon", "services", "lsass",
        "lsaiso", "svchost", "dwm", "fontdrvhost", "registry", "memcompression",
        "conhost", "openconsole", "consent", "werfault", "wermgr", "msmpeng",
        "mssense", "smartscreen", "securityhealthservice", "audiodg",
        "java", "javaw", "capstoneedr", "injector"));

    // Starting exclusions for "protect all" mode. Unlike NEVER_INJECT the
    // user can remove these. They're desktop-shell processes: while one waits
    // on a 2-minute Allow/Kill decision, the taskbar, Start menu or typing can
    // freeze for the user.
    private static final List<String> DEFAULT_EXCLUSIONS = Arrays.asList(
        "explorer.exe", "searchhost.exe", "startmenuexperiencehost.exe",
        "shellexperiencehost.exe", "textinputhost.exe", "ctfmon.exe",
        "sihost.exe", "runtimebroker.exe");

    // ---- configuration ---------------------------------------------------

    private final Path configFile = configDirectory().resolve("config.properties");
    private final Path appDir = findAppDirectory();

    private final DefaultListModel<String> protectedPathsModel = new DefaultListModel<>();
    private final DefaultListModel<String> watchedModel = new DefaultListModel<>();
    private final DefaultListModel<String> excludedModel = new DefaultListModel<>();
    private final JRadioButton protectAllRadio =
        new JRadioButton("Protect every new program, except the exclusions");
    private final JRadioButton onlyListedRadio =
        new JRadioButton("Protect only the programs listed");
    private final JCheckBox injectExistingBox =
        new JCheckBox("Also protect programs that were already running when the console started");
    private boolean readmeAcknowledged = false;

    // Snapshot of the saved configuration the watcher actually uses.
    private volatile List<String> activeProtectedPaths = new ArrayList<>();
    private volatile Set<String> activeWatched = new HashSet<>();
    private volatile Set<String> activeExcluded = new HashSet<>();
    private volatile boolean activeProtectAll = true;
    private volatile boolean activeInjectExisting = false;

    // ---- UI --------------------------------------------------------------

    private final JTextArea log = new JTextArea();
    private final JPanel pendingPanel = new JPanel();
    private final JLabel statusLabel = new JLabel("Starting...");
    private final JLabel configStatus = new JLabel(" ");
    private final DefaultTableModel processTable = new DefaultTableModel(
        new Object[] {"PID", "Program", "Status", "Since"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    // ---- process watcher state (only touched on the watcher thread) ------

    private final ScheduledExecutorService watcher =
        Executors.newSingleThreadScheduledExecutor(r -> new Thread(r, "edr-process-watcher"));
    // A few workers, because many programs can start at once (logon, opening
    // a browser) and each injection takes a fraction of a second.
    private final ExecutorService injectorRunner =
        Executors.newFixedThreadPool(4, r -> new Thread(r, "edr-injector-runner"));
    private final Set<Long> considered = new HashSet<>();
    private final Map<Long, String> injected = new HashMap<>(); // pid -> program name
    // PIDs the injector skipped or failed on - never sent folder updates.
    private final Set<Long> notProtected = ConcurrentHashMap.newKeySet();
    private volatile boolean baselinePending = true;
    private final long ownPid = ProcessHandle.current().pid();

    public EDRConsole() {
        super("Capstone EDR Console");
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        setSize(900, 640);
        setLocationRelativeTo(null);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Alerts", buildAlertsTab());
        tabs.addTab("Monitored processes", buildProcessesTab());
        tabs.addTab("Configuration", buildConfigTab());

        statusLabel.setBorder(new EmptyBorder(6, 10, 6, 10));
        getContentPane().add(tabs, BorderLayout.CENTER);
        getContentPane().add(statusLabel, BorderLayout.SOUTH);

        addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent e) { confirmExit(); }
        });

        loadConfig();
        applyConfig(false);
    }

    // =====================================================================
    // Tabs
    // =====================================================================

    private JComponent buildAlertsTab() {
        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        log.setBackground(new Color(0x1e1e1e));
        log.setForeground(new Color(0xd4d4d4));
        JScrollPane logScroll = new JScrollPane(log);
        logScroll.setBorder(BorderFactory.createTitledBorder("Activity log"));

        pendingPanel.setLayout(new BoxLayout(pendingPanel, BoxLayout.Y_AXIS));
        JScrollPane pendingScroll = new JScrollPane(pendingPanel);
        pendingScroll.setBorder(BorderFactory.createTitledBorder("Pending decisions"));
        pendingScroll.setPreferredSize(new Dimension(880, 200));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, pendingScroll, logScroll);
        split.setResizeWeight(0.4);
        return split;
    }

    private JComponent buildProcessesTab() {
        JTable table = new JTable(processTable);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(0).setMaxWidth(90);
        table.getColumnModel().getColumn(3).setMaxWidth(110);
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(new EmptyBorder(8, 8, 8, 8));
        panel.add(new JLabel("Running programs the console has protected or skipped. Programs "
            + "disappear from this list when they exit."), BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        return panel;
    }

    private JComponent buildConfigTab() {
        // Protected folders
        JList<String> pathList = new JList<>(protectedPathsModel);
        JButton addPath = new JButton("Add folder...");
        JButton removePath = new JButton("Remove");
        addPath.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            chooser.setDialogTitle("Choose a folder to protect");
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                String path = chooser.getSelectedFile().getAbsolutePath();
                if (!protectedPathsModel.contains(path)) protectedPathsModel.addElement(path);
                markUnsaved();
            }
        });
        removePath.addActionListener(e -> {
            for (String s : pathList.getSelectedValuesList()) protectedPathsModel.removeElement(s);
            markUnsaved();
        });
        JPanel pathsPanel = listPanel("Protected folders",
            "Reads of any file inside these folders by a protected program raise an alert.",
            pathList, addPath, removePath, null);

        // Watched programs
        JList<String> watchList = new JList<>(watchedModel);
        JTextField newProgram = new JTextField(16);
        JButton addProgram = new JButton("Add");
        JButton removeProgram = new JButton("Remove");
        Runnable doAdd = () -> {
            String name = newProgram.getText().trim().toLowerCase(Locale.ROOT);
            if (name.isEmpty()) return;
            if (NEVER_INJECT.contains(stripExe(name))) {
                JOptionPane.showMessageDialog(this,
                    "\"" + name + "\" is a core Windows or EDR process and can't be protected.\n"
                    + "Injecting into it could crash or hang the system.",
                    "Not allowed", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (!watchedModel.contains(name)) watchedModel.addElement(name);
            newProgram.setText("");
            markUnsaved();
        };
        addProgram.addActionListener(e -> doAdd.run());
        newProgram.addActionListener(e -> doAdd.run());
        removeProgram.addActionListener(e -> {
            for (String s : watchList.getSelectedValuesList()) watchedModel.removeElement(s);
            markUnsaved();
        });
        JPanel entry = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        entry.add(new JLabel("Program name (e.g. notepad.exe):"));
        entry.add(newProgram);
        JPanel watchPanel = listPanel("Only protect these programs",
            "Used only in \"protect only the programs listed\" mode.",
            watchList, addProgram, removeProgram, entry);

        // Exclusions (used in protect-all mode)
        JList<String> excludeList = new JList<>(excludedModel);
        JTextField newExclusion = new JTextField(16);
        JButton addExclusion = new JButton("Add");
        JButton removeExclusion = new JButton("Remove");
        Runnable doExclude = () -> {
            String name = newExclusion.getText().trim().toLowerCase(Locale.ROOT);
            if (name.isEmpty()) return;
            if (!excludedModel.contains(name)) excludedModel.addElement(name);
            newExclusion.setText("");
            markUnsaved();
        };
        addExclusion.addActionListener(e -> doExclude.run());
        newExclusion.addActionListener(e -> doExclude.run());
        removeExclusion.addActionListener(e -> {
            for (String s : excludeList.getSelectedValuesList()) excludedModel.removeElement(s);
            markUnsaved();
        });
        JPanel exEntry = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        exEntry.add(new JLabel("Program name:"));
        exEntry.add(newExclusion);
        JPanel excludePanel = listPanel("Excluded programs",
            "Never protected in \"protect every new program\" mode. Core Windows processes, "
            + "Windows services and 32-bit programs are always skipped.",
            excludeList, addExclusion, removeExclusion, exEntry);

        ButtonGroup mode = new ButtonGroup();
        mode.add(protectAllRadio);
        mode.add(onlyListedRadio);
        Runnable syncMode = () -> {
            setTreeEnabled(excludePanel, protectAllRadio.isSelected());
            setTreeEnabled(watchPanel, onlyListedRadio.isSelected());
        };
        protectAllRadio.addActionListener(e -> { syncMode.run(); markUnsaved(); });
        onlyListedRadio.addActionListener(e -> { syncMode.run(); markUnsaved(); });
        modeSync = syncMode;

        injectExistingBox.addActionListener(e -> markUnsaved());

        JButton save = new JButton("Save and apply");
        save.addActionListener(e -> {
            saveConfig();
            applyConfig(true);
        });
        JButton readme = new JButton("Open README");
        readme.addActionListener(e -> openReadme());

        JPanel bottom = new JPanel();
        bottom.setLayout(new BoxLayout(bottom, BoxLayout.Y_AXIS));
        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT));
        row1.add(injectExistingBox);
        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT));
        row2.add(save);
        row2.add(readme);
        row2.add(configStatus);
        JLabel note = new JLabel("<html><i>Note: a program is protected about one second after it "
            + "starts, so anything it reads in that first second is not checked. Changes to "
            + "protected folders are pushed to programs already being protected.</i></html>");
        note.setBorder(new EmptyBorder(0, 8, 6, 8));
        bottom.add(row1);
        bottom.add(row2);
        bottom.add(note);

        JPanel modePanel = new JPanel();
        modePanel.setLayout(new BoxLayout(modePanel, BoxLayout.Y_AXIS));
        modePanel.setBorder(BorderFactory.createTitledBorder("Which programs to protect"));
        modePanel.add(protectAllRadio);
        modePanel.add(onlyListedRadio);
        modePanel.setAlignmentX(Component.LEFT_ALIGNMENT);

        JPanel programLists = new JPanel(new GridLayout(2, 1, 0, 6));
        programLists.add(excludePanel);
        programLists.add(watchPanel);
        JPanel right = new JPanel(new BorderLayout(0, 6));
        right.add(modePanel, BorderLayout.NORTH);
        right.add(programLists, BorderLayout.CENTER);

        JPanel lists = new JPanel(new GridLayout(1, 2, 8, 0));
        lists.add(pathsPanel);
        lists.add(right);

        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBorder(new EmptyBorder(8, 8, 8, 8));
        panel.add(lists, BorderLayout.CENTER);
        panel.add(bottom, BorderLayout.SOUTH);
        return panel;
    }

    private static JPanel listPanel(String title, String help, JList<String> list,
                                    JButton add, JButton remove, JComponent extra) {
        JPanel p = new JPanel(new BorderLayout(4, 4));
        p.setBorder(BorderFactory.createTitledBorder(title));
        JLabel h = new JLabel("<html>" + help + "</html>");
        h.setBorder(new EmptyBorder(2, 4, 4, 4));
        p.add(h, BorderLayout.NORTH);
        p.add(new JScrollPane(list), BorderLayout.CENTER);
        JPanel buttons = new JPanel();
        buttons.setLayout(new BoxLayout(buttons, BoxLayout.Y_AXIS));
        if (extra != null) buttons.add(extra);
        JPanel b = new JPanel(new FlowLayout(FlowLayout.LEFT));
        b.add(add);
        b.add(remove);
        buttons.add(b);
        p.add(buttons, BorderLayout.SOUTH);
        return p;
    }

    private Runnable modeSync = () -> { };

    private static void setTreeEnabled(Component c, boolean enabled) {
        c.setEnabled(enabled);
        if (c instanceof Container) {
            for (Component child : ((Container) c).getComponents()) setTreeEnabled(child, enabled);
        }
    }

    private void markUnsaved() {
        configStatus.setText("Unsaved changes");
        configStatus.setForeground(new Color(0xb26a00));
    }

    // =====================================================================
    // Configuration file
    // =====================================================================

    private static Path configDirectory() {
        String override = System.getProperty("edr.configdir");
        if (override != null) return Paths.get(override);
        String appData = System.getenv("APPDATA");
        Path base = appData != null ? Paths.get(appData) : Paths.get(System.getProperty("user.home"));
        return base.resolve("CapstoneEDR");
    }

    private static Path findAppDirectory() {
        try {
            Path p = Paths.get(EDRConsole.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            return Files.isDirectory(p) ? p : p.getParent();
        } catch (Exception e) {
            return Paths.get(System.getProperty("user.dir"));
        }
    }

    private void loadConfig() {
        Properties props = new Properties();
        if (Files.exists(configFile)) {
            try (Reader r = Files.newBufferedReader(configFile, StandardCharsets.UTF_8)) {
                props.load(r);
            } catch (IOException e) {
                appendLog("Could not read settings (" + e.getMessage() + "); starting with defaults.");
            }
        }
        for (String s : split(props.getProperty("protectedPaths", ""), "\\|"))
            protectedPathsModel.addElement(s);
        for (String s : split(props.getProperty("watchedPrograms", ""), ","))
            watchedModel.addElement(s.toLowerCase(Locale.ROOT));
        String exclusions = props.getProperty("excludedPrograms");
        for (String s : exclusions == null ? DEFAULT_EXCLUSIONS : split(exclusions, ","))
            excludedModel.addElement(s.toLowerCase(Locale.ROOT));
        boolean all = !"listed".equals(props.getProperty("mode", "all"));
        protectAllRadio.setSelected(all);
        onlyListedRadio.setSelected(!all);
        modeSync.run();
        injectExistingBox.setSelected(Boolean.parseBoolean(props.getProperty("injectExisting", "false")));
        readmeAcknowledged = Boolean.parseBoolean(props.getProperty("readmeAcknowledged", "false"));
    }

    private void saveConfig() {
        Properties props = new Properties();
        props.setProperty("protectedPaths", String.join("|", Collections.list(protectedPathsModel.elements())));
        props.setProperty("watchedPrograms", String.join(",", Collections.list(watchedModel.elements())));
        props.setProperty("excludedPrograms", String.join(",", Collections.list(excludedModel.elements())));
        props.setProperty("mode", protectAllRadio.isSelected() ? "all" : "listed");
        props.setProperty("injectExisting", Boolean.toString(injectExistingBox.isSelected()));
        props.setProperty("readmeAcknowledged", Boolean.toString(readmeAcknowledged));
        try {
            Files.createDirectories(configFile.getParent());
            try (Writer w = Files.newBufferedWriter(configFile, StandardCharsets.UTF_8)) {
                props.store(w, "Capstone EDR settings");
            }
            configStatus.setText("Saved");
            configStatus.setForeground(new Color(0x2e7d32));
        } catch (IOException e) {
            configStatus.setText("Save failed: " + e.getMessage());
            configStatus.setForeground(new Color(0xc62828));
        }
    }

    private static List<String> split(String s, String regex) {
        List<String> out = new ArrayList<>();
        for (String part : s.split(regex)) if (!part.trim().isEmpty()) out.add(part.trim());
        return out;
    }

    // Copies the edited lists into what the watcher uses. Called at startup
    // and on "Save and apply".
    private void applyConfig(boolean pushToRunning) {
        activeProtectedPaths = new ArrayList<>(Collections.list(protectedPathsModel.elements()));
        Set<String> w = new HashSet<>();
        for (String s : Collections.list(watchedModel.elements())) w.add(stripExe(s));
        activeWatched = w;
        Set<String> x = new HashSet<>();
        for (String s : Collections.list(excludedModel.elements())) x.add(stripExe(s));
        activeExcluded = x;
        activeProtectAll = protectAllRadio.isSelected();
        activeInjectExisting = injectExistingBox.isSelected();

        appendLog("Settings applied: " + activeProtectedPaths.size() + " protected folder(s); "
            + (activeProtectAll
                ? "protecting every new program except " + activeExcluded.size() + " exclusion(s)."
                : "protecting " + activeWatched.size() + " listed program(s)."));
        if (!activeProtectAll && activeWatched.isEmpty())
            appendLog("No programs listed - add some in the Configuration tab.");
        if (activeProtectedPaths.isEmpty())
            appendLog("No protected folders set - only reads from code with no file on disk will alert.");

        // The watcher thread owns its own state; hand the rest to it.
        watcher.execute(() -> {
            considered.clear();     // re-evaluate everything against the new watch list
            baselinePending = true; // ...treating what's running now as "already running"
            if (pushToRunning) {
                for (Map.Entry<Long, String> e : new ArrayList<>(injected.entrySet())) {
                    if (notProtected.contains(e.getKey())) continue;
                    long pid = e.getKey();
                    String name = e.getValue();
                    injectorRunner.execute(() -> runInjector(pid, name, true));
                }
            }
        });
    }

    // =====================================================================
    // Process watcher
    // =====================================================================

    private void startWatcher() {
        watcher.scheduleWithFixedDelay(() -> {
            try {
                scanOnce();
            } catch (Throwable t) {
                appendLog("Process watcher error: " + t);
            }
        }, 0, WATCH_INTERVAL_MS, TimeUnit.MILLISECONDS);
    }

    private void scanOnce() {
        boolean baseline = baselinePending;
        baselinePending = false;
        Set<String> watched = activeWatched;
        Set<String> excluded = activeExcluded;
        boolean protectAll = activeProtectAll;
        Set<Long> live = new HashSet<>();

        ProcessHandle.allProcesses().forEach(ph -> {
            long pid = ph.pid();
            live.add(pid);
            if (pid == ownPid || considered.contains(pid) || injected.containsKey(pid)) return;
            considered.add(pid);

            if (baseline && !activeInjectExisting) return; // was already running; user said leave it
            if (isDescendantOfSelf(ph)) return;            // our own injector.exe runs, etc.

            String name = ph.info().command().map(EDRConsole::baseName).orElse(null);
            if (name == null) return; // Windows hides the path of some protected processes
            String key = stripExe(name.toLowerCase(Locale.ROOT));
            if (NEVER_INJECT.contains(key)) return;
            if (protectAll ? excluded.contains(key) : !watched.contains(key)) return;

            injected.put(pid, name);
            setProcessRow(pid, name, "Injecting...");
            injectorRunner.execute(() -> runInjector(pid, name, false));
        });

        considered.retainAll(live);
        for (Long pid : new ArrayList<>(injected.keySet())) {
            if (!live.contains(pid)) {
                String name = injected.remove(pid);
                if (!notProtected.remove(pid))
                    appendLog("Protected program exited: " + name + " (PID " + pid + ")");
                removeProcessRow(pid); // keeps the table to what's running now
            }
        }
    }

    private boolean isDescendantOfSelf(ProcessHandle ph) {
        Optional<ProcessHandle> p = ph.parent();
        int depth = 0;
        while (p.isPresent() && depth++ < 8) {
            if (p.get().pid() == ownPid) return true;
            p = p.get().parent();
        }
        return false;
    }

    // Runs the unchanged, tested injector.exe: injector.exe <PID> <path>...
    // With update=true it re-runs against an already-injected process; the
    // DLL is already loaded there, so LoadLibraryW just returns the existing
    // module (DllMain does not run again) and SetProtectedDirs replaces the
    // folder list.
    private void runInjector(long pid, String name, boolean update) {
        List<String> cmd = new ArrayList<>();
        cmd.add(injectorPath().toString());
        cmd.add(Long.toString(pid));
        List<String> paths = activeProtectedPaths;
        if (paths.isEmpty()) {
            // injector.exe requires at least one path argument. A path that
            // can't exist keeps the folder check inert while the
            // unbacked-caller check still works.
            cmd.add("NONE:\\no-protected-folders");
        } else {
            cmd.addAll(paths);
        }

        if (!Files.isRegularFile(injectorPath())) {
            notProtected.add(pid);
            setProcessRow(pid, name, "NOT PROTECTED - injector.exe missing");
            warnInjectorMissing();
            return;
        }
        if (injectorMissingWarned.compareAndSet(true, false)) {
            appendLog("injector.exe is back - new programs are being protected again.");
            setStatus("Listening on 127.0.0.1:" + PORT + " | watching for protected programs");
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(injectorPath().getParent().toFile()); // injector finds read_guard.dll here
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            String output;
            try (InputStream in = proc.getInputStream()) {
                output = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
            }
            boolean finished = proc.waitFor(20, TimeUnit.SECONDS);
            if (!finished) proc.destroyForcibly();
            int code = finished ? proc.exitValue() : -1;

            if (code == 0) {
                appendLog((update ? "Updated folders for " : "Protected ") + name + " (PID " + pid + ")");
                setProcessRow(pid, name, "Protected");
            } else if (code == 3) {
                // Deliberately skipped by injector.exe (Windows service or
                // 32-bit program). Shown in the table, kept out of the log
                // so it doesn't drown real events.
                notProtected.add(pid);
                String reason = output.replaceFirst("^Skipped: PID \\d+ is an? ", "").replace(".", "");
                setProcessRow(pid, name, "Skipped - " + reason);
            } else {
                if (!update) notProtected.add(pid);
                appendLog("Injector failed for " + name + " (PID " + pid + "), exit " + code + ": "
                    + output.replace('\n', ' '));
                setProcessRow(pid, name, update ? "Protected (folder update failed)" : "Failed - see log");
            }
        } catch (Exception e) {
            notProtected.add(pid);
            appendLog("Could not run injector for " + name + " (PID " + pid + "): " + e.getMessage());
            setProcessRow(pid, name, "Failed - see log");
        }
    }

    // Found during live testing, 2026-11-24: Windows Defender quarantined
    // injector.exe partway through a session. Before this check, every new
    // program after that point just showed "Failed - see log" and was
    // silently left unprotected. Now the user is told once, loudly.
    private final java.util.concurrent.atomic.AtomicBoolean injectorMissingWarned =
        new java.util.concurrent.atomic.AtomicBoolean(false);

    private void warnInjectorMissing() {
        if (!injectorMissingWarned.compareAndSet(false, true)) return;
        appendLog("WARNING: injector.exe is missing from " + injectorPath().getParent()
            + " - NEW PROGRAMS ARE NOT BEING PROTECTED. Programs already protected still are.");
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("WARNING: injector.exe missing - new programs are NOT protected");
            statusLabel.setForeground(new Color(0xc62828));
            JOptionPane.showMessageDialog(this,
                "injector.exe has been removed from the Capstone EDR folder:\n"
                + injectorPath().getParent() + "\n\n"
                + "New programs are NOT being protected until it is restored.\n\n"
                + "This is usually Windows Security quarantining it. Check\n"
                + "Windows Security > Virus & threat protection > Protection history,\n"
                + "restore the file, and see the README section on Windows Security.",
                "Capstone EDR - protection stopped", JOptionPane.WARNING_MESSAGE);
        });
    }

    private Path injectorPath() {
        String override = System.getProperty("edr.injector");
        return override != null ? Paths.get(override) : appDir.resolve("injector.exe");
    }

    private void setProcessRow(long pid, String name, String status) {
        String stamp = new SimpleDateFormat("HH:mm:ss").format(new Date());
        SwingUtilities.invokeLater(() -> {
            for (int r = 0; r < processTable.getRowCount(); r++) {
                if (processTable.getValueAt(r, 0).equals(pid)) {
                    processTable.setValueAt(status, r, 2);
                    processTable.setValueAt(stamp, r, 3);
                    return;
                }
            }
            // An injection can finish after its program already exited and
            // its row was removed - don't bring the row back.
            if (ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false))
                processTable.addRow(new Object[] {pid, name, status, stamp});
        });
    }

    private void removeProcessRow(long pid) {
        SwingUtilities.invokeLater(() -> {
            for (int r = 0; r < processTable.getRowCount(); r++) {
                if (processTable.getValueAt(r, 0).equals(pid)) {
                    processTable.removeRow(r);
                    return;
                }
            }
        });
    }

    private static String baseName(String path) {
        int i = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/'));
        return i >= 0 ? path.substring(i + 1) : path;
    }

    private static String stripExe(String name) {
        return name.endsWith(".exe") ? name.substring(0, name.length() - 4) : name;
    }

    // =====================================================================
    // Alert server (same protocol and decision logic as EDRServerGui.java)
    // =====================================================================

    private void appendLog(String line) {
        String stamp = new SimpleDateFormat("HH:mm:ss").format(new Date());
        System.out.println("[" + stamp + "] " + line); // visible when run with java.exe for debugging
        SwingUtilities.invokeLater(() -> {
            log.append("[" + stamp + "] " + line + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
    }

    private void setStatus(String text) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText(text);
            statusLabel.setForeground(UIManager.getColor("Label.foreground"));
        });
    }

    private static String programForPid(String pid) {
        try {
            return ProcessHandle.of(Long.parseLong(pid))
                .flatMap(ph -> ph.info().command()).map(EDRConsole::baseName).orElse("unknown");
        } catch (NumberFormatException e) {
            return "unknown";
        }
    }

    private boolean showDecisionPrompt(String kind, String pid, String subject, String detail) {
        CompletableFuture<Boolean> decision = new CompletableFuture<>();
        AtomicReference<JPanel> cardRef = new AtomicReference<>();
        String program = programForPid(pid);

        SwingUtilities.invokeLater(() -> {
            JPanel card = new JPanel(new BorderLayout(8, 8));
            card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xffa500), 2),
                new EmptyBorder(8, 8, 8, 8)));

            JTextArea details = new JTextArea(
                "Kind:    " + kind + "\n" +
                "Program: " + program + " (PID " + pid + ")\n" +
                "Subject: " + subject + "\n" +
                "Detail:  " + detail);
            details.setEditable(false);
            details.setLineWrap(true);
            details.setWrapStyleWord(true);
            details.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            details.setBackground(new Color(0xfff3e0));

            JButton allowBtn = new JButton("Allow");
            JButton killBtn = new JButton("Kill");
            allowBtn.setBackground(new Color(0x2e7d32));
            allowBtn.setForeground(Color.WHITE);
            killBtn.setBackground(new Color(0xc62828));
            killBtn.setForeground(Color.WHITE);
            allowBtn.addActionListener(e -> decision.complete(true));
            killBtn.addActionListener(e -> decision.complete(false));

            JPanel buttons = new JPanel();
            buttons.add(allowBtn);
            buttons.add(killBtn);
            buttons.add(new JLabel("No answer in 2 minutes = denied"));

            card.add(details, BorderLayout.CENTER);
            card.add(buttons, BorderLayout.SOUTH);

            cardRef.set(card);
            pendingPanel.add(card);
            pendingPanel.revalidate();
            pendingPanel.repaint();

            setExtendedState(getExtendedState() & ~Frame.ICONIFIED);
            toFront();
            Toolkit.getDefaultToolkit().beep();
        });

        boolean result;
        try {
            result = decision.get(DECISION_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (Exception timeoutOrInterrupted) {
            result = false; // no answer in time - fail closed
        }

        SwingUtilities.invokeLater(() -> {
            JPanel card = cardRef.get();
            if (card != null && card.getParent() == pendingPanel) {
                pendingPanel.remove(card);
                pendingPanel.revalidate();
                pendingPanel.repaint();
            }
        });
        return result;
    }

    private void handleClient(Socket client) {
        String remote = client.getInetAddress() + ":" + client.getPort();
        appendLog("Connected: " + remote);
        try (BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
             OutputStream out = client.getOutputStream()) {
            String line;
            while ((line = in.readLine()) != null) {
                String[] parts = line.split("\\|", 4);
                if (parts.length < 4) {
                    appendLog("Malformed message, ignoring: " + line);
                    continue;
                }
                String kind = parts[0], pid = parts[1], subject = parts[2], detail = parts[3];
                appendLog("ALERT kind=" + kind + " pid=" + pid + " subject=" + subject);

                boolean allowed = showDecisionPrompt(kind, pid, subject, detail);
                appendLog((allowed ? "-> Allowed: " : "-> Killed/Denied: ") + subject);
                out.write(allowed ? 'A' : 'K');
                out.flush();
            }
        } catch (IOException e) {
            appendLog("Connection error (" + remote + "): " + e.getMessage());
        } finally {
            appendLog("Disconnected: " + remote);
            try { client.close(); } catch (IOException ignored) { }
        }
    }

    private ServerSocket openServer() throws IOException {
        return new ServerSocket(PORT, 50, InetAddress.getLoopbackAddress());
    }

    private void runServer(ServerSocket serverSocket) {
        ExecutorService pool = Executors.newCachedThreadPool();
        try (ServerSocket ss = serverSocket) {
            setStatus("Listening on 127.0.0.1:" + PORT + " | watching for protected programs");
            appendLog("EDR console listening on 127.0.0.1:" + PORT);
            while (true) {
                Socket client = ss.accept();
                pool.submit(() -> handleClient(client));
            }
        } catch (IOException e) {
            setStatus("Server error: " + e.getMessage());
            appendLog("Fatal server error: " + e.getMessage());
        }
    }

    // =====================================================================
    // README popup and exit
    // =====================================================================

    private void showFirstRunReadme() {
        if (readmeAcknowledged) return;
        JCheckBox dontShow = new JCheckBox("Don't show this again");
        Object[] message = {
            "Welcome to Capstone EDR.\n\n"
            + "Before you start, read the README. It walks through choosing protected\n"
            + "folders and programs, what an alert means, and how to answer one.\n\n"
            + "Every program you start from now on is protected, except the exclusions in the\n"
            + "Configuration tab. Add the folders you want protected there first.",
            dontShow };
        Object[] options = {"Open README", "Close"};
        int choice = JOptionPane.showOptionDialog(this, message, "Capstone EDR - first run",
            JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null, options, options[0]);
        if (choice == 0) openReadme();
        if (dontShow.isSelected()) {
            readmeAcknowledged = true;
            saveConfig();
            configStatus.setText(" ");
        }
    }

    private void openReadme() {
        Path readme = appDir.resolve("README.md");
        try {
            if (Files.exists(readme) && Desktop.isDesktopSupported()) {
                Desktop.getDesktop().open(readme.toFile());
                return;
            }
        } catch (Exception ignored) {
            // fall through to showing the path
        }
        JOptionPane.showMessageDialog(this, "The README is at:\n" + readme,
            "README", JOptionPane.INFORMATION_MESSAGE);
    }

    private void confirmExit() {
        int choice = JOptionPane.showConfirmDialog(this,
            "While the console is closed, protected programs cannot reach it, so they will\n"
            + "be DENIED every read of a protected folder (fail-closed) until they restart.\n\n"
            + "Exit Capstone EDR?",
            "Exit", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice == JOptionPane.YES_OPTION) System.exit(0);
    }

    // =====================================================================

    public static void main(String[] args) {
        EDRConsole gui = new EDRConsole();
        ServerSocket server;
        try {
            server = gui.openServer();
        } catch (IOException e) {
            JOptionPane.showMessageDialog(null,
                "Capstone EDR could not start: port " + PORT + " is already in use.\n"
                + "Another copy of the console is probably already running.",
                "Capstone EDR", JOptionPane.ERROR_MESSAGE);
            System.exit(1);
            return;
        }
        SwingUtilities.invokeLater(() -> {
            gui.setVisible(true);
            gui.showFirstRunReadme();
        });
        new Thread(() -> gui.runServer(server), "edr-accept-thread").start();
        gui.startWatcher();
    }
}
