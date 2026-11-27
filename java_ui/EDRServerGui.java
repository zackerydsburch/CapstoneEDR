// EDRServerGui.java
//
// GUI version of the EDR console. Same wire protocol as the original
// console EDRServer.java (so read_guard.dll / ipc_common.cpp need no
// changes at all) - "kind|pid|subject|detail\n" in, a single 'A' or 'K'
// byte back - just with a Swing window instead of stdin/stdout.
//
// One background thread per connected client (a client is one injected
// target process's persistent socket - it can send many alerts over the
// same connection over its lifetime, not just one). Each alert is shown as
// a card in the "Pending decisions" panel with Allow/Kill buttons; clicking
// one unblocks that client's handler thread and sends the reply.
//
// Build:  javac EDRServerGui.java
// Run:    java EDRServerGui

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.*;
import java.net.*;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.concurrent.*;

public class EDRServerGui extends JFrame {

    private static final int PORT = 9999;

    // Matches the 2-minute decision timeout read_guard.dll's
    // ipc_common.cpp now gives a human before it fails closed on its own.
    // Giving the GUI the same window (plus a small margin) means an
    // analyst who is genuinely too slow sees the same outcome the C++
    // side already enforced, instead of the GUI waiting indefinitely.
    private static final long DECISION_TIMEOUT_SECONDS = 130;

    private final JTextArea log = new JTextArea();
    private final JPanel pendingPanel = new JPanel();
    private final JLabel statusLabel = new JLabel("Starting...");

    public EDRServerGui() {
        super("EDR Console");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(860, 600);
        setLocationRelativeTo(null);

        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        log.setBackground(new Color(0x1e1e1e));
        log.setForeground(new Color(0xd4d4d4));
        JScrollPane logScroll = new JScrollPane(log);
        logScroll.setBorder(BorderFactory.createTitledBorder("Activity log"));

        pendingPanel.setLayout(new BoxLayout(pendingPanel, BoxLayout.Y_AXIS));
        JScrollPane pendingScroll = new JScrollPane(pendingPanel);
        pendingScroll.setBorder(BorderFactory.createTitledBorder("Pending decisions"));
        pendingScroll.setPreferredSize(new Dimension(860, 180));

        statusLabel.setBorder(new EmptyBorder(6, 10, 6, 10));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, pendingScroll, logScroll);
        split.setResizeWeight(0.35);

        getContentPane().add(split, BorderLayout.CENTER);
        getContentPane().add(statusLabel, BorderLayout.SOUTH);
    }

    private void appendLog(String line) {
        String stamp = new SimpleDateFormat("HH:mm:ss").format(new Date());
        SwingUtilities.invokeLater(() -> {
            log.append("[" + stamp + "] " + line + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
    }

    private void setStatus(String text) {
        SwingUtilities.invokeLater(() -> statusLabel.setText(text));
    }

    // Shows one pending-decision card and blocks the CALLING thread (a
    // per-client handler thread, never the Swing event thread) until the
    // analyst clicks Allow or Kill, or DECISION_TIMEOUT_SECONDS elapses.
    private boolean showDecisionPrompt(String kind, String pid, String subject, String detail) {
        CompletableFuture<Boolean> decision = new CompletableFuture<>();
        java.util.concurrent.atomic.AtomicReference<JPanel> cardRef = new java.util.concurrent.atomic.AtomicReference<>();

        SwingUtilities.invokeLater(() -> {
            JPanel card = new JPanel(new BorderLayout(8, 8));
            card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xffa500), 2),
                new EmptyBorder(8, 8, 8, 8)));

            JTextArea details = new JTextArea(
                "Kind:    " + kind + "\n" +
                "PID:     " + pid + "\n" +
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

            JPanel buttons = new JPanel();
            buttons.add(allowBtn);
            buttons.add(killBtn);

            allowBtn.addActionListener(e -> decision.complete(true));
            killBtn.addActionListener(e -> decision.complete(false));

            card.add(details, BorderLayout.CENTER);
            card.add(buttons, BorderLayout.SOUTH);

            cardRef.set(card);
            pendingPanel.add(card);
            pendingPanel.revalidate();
            pendingPanel.repaint();

            // A decision waiting on a human shouldn't sit unnoticed behind
            // other windows.
            toFront();
            Toolkit.getDefaultToolkit().beep();
        });

        boolean result;
        try {
            result = decision.get(DECISION_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (Exception timeoutOrInterrupted) {
            result = false; // no answer in time - fail closed
        }

        // Remove the card whether it got here by a click or by timing out.
        // Previously this only happened inside the button handlers above,
        // so a card whose decision resolved by timeout (nobody clicked
        // anything) was left sitting in the GUI forever even though the
        // underlying connection was already gone. (Found via real
        // testing, 2026-11-11.) Re-checking the parent makes this safe to
        // run even when a click already removed the card.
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
                // limit=4 so a '|' inside detail (DescribeCaller's output
                // uses " | " as its own separator) stays part of detail
                // instead of being split again.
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

    private void runServer() {
        ExecutorService pool = Executors.newCachedThreadPool();
        try (ServerSocket serverSocket = new ServerSocket(PORT, 50, InetAddress.getLoopbackAddress())) {
            setStatus("Listening on 127.0.0.1:" + PORT);
            appendLog("EDR console server listening on 127.0.0.1:" + PORT);
            while (true) {
                Socket client = serverSocket.accept();
                pool.submit(() -> handleClient(client));
            }
        } catch (IOException e) {
            setStatus("Server error: " + e.getMessage());
            appendLog("Fatal server error: " + e.getMessage());
        }
    }

    public static void main(String[] args) {
        EDRServerGui gui = new EDRServerGui();
        SwingUtilities.invokeLater(() -> gui.setVisible(true));
        new Thread(gui::runServer, "edr-accept-thread").start();
    }
}
