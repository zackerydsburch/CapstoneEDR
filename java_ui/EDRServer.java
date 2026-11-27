// EDRServer.java
//
// Console alert server. Loopback-only (127.0.0.1) - deliberately scoped so
// no network auth/encryption is needed for this build. Protocol is generic
// (kind|pid|subject|detail) so later hooks can reuse it unchanged.
//
// Build: javac EDRServer.java
// Run:   java EDRServer

import java.io.*;
import java.net.*;

public class EDRServer {
    private static final int PORT = 9999;

    public static void main(String[] args) throws IOException {
        InetAddress loopback = InetAddress.getLoopbackAddress();

        try (ServerSocket serverSocket = new ServerSocket(PORT, 50, loopback)) {
            System.out.println("EDR console server listening on " + loopback.getHostAddress() + ":" + PORT);

            BufferedReader consoleIn = new BufferedReader(new InputStreamReader(System.in));

            while (true) {
                try (Socket client = serverSocket.accept()) {
                    client.setSoTimeout(5000);
                    BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
                    OutputStream out = client.getOutputStream();

                    String line = in.readLine();
                    if (line == null) {
                        continue;
                    }

                    String[] parts = line.split("\\|", 4);
                    if (parts.length < 4) {
                        // Malformed message - deny rather than guess.
                        out.write('K');
                        out.flush();
                        continue;
                    }

                    String kind = parts[0];
                    String pid = parts[1];
                    String subject = parts[2];
                    String detail = parts[3];

                    System.out.println();
                    System.out.println("=== ALERT ===");
                    System.out.println("Kind:    " + kind);
                    System.out.println("PID:     " + pid);
                    System.out.println("Subject: " + subject);
                    System.out.println("Detail:  " + detail);
                    System.out.print("Allow or Kill? [A/k]: ");
                    System.out.flush();

                    String decision = consoleIn.readLine();
                    boolean allow = decision != null && decision.trim().equalsIgnoreCase("A");

                    out.write(allow ? 'A' : 'K');
                    out.flush();

                    System.out.println(allow ? "-> Allowed" : "-> Killed/Denied");
                } catch (IOException e) {
                    System.out.println("Connection error: " + e.getMessage());
                }
            }
        }
    }
}
