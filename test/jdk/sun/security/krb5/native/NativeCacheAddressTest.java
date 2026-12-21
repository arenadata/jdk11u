/*
 * Copyright (c) 2026, Oracle and/or its affiliates. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * version 2 for more details (a copy is included in the LICENSE file that
 * accompanied this code).
 *
 * You should have received a copy of the GNU General Public License version
 * 2 along with this work; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * Please contact Oracle, 500 Oracle Parkway, Redwood Shores, CA 94065 USA
 * or visit www.oracle.com if you need additional information or have any
 * questions.
 */

/*
 * @test
 * @summary Native ccache lookup keeps the host addresses of a TGT
 * @requires os.family != "windows"
 * @modules java.security.jgss/sun.security.krb5
 *          java.security.jgss/sun.security.krb5.internal:+open
 *          java.security.jgss/sun.security.krb5.internal.ccache
 * @compile NativeCacheAddressTest.java
 * @run main/othervm/native NativeCacheAddressTest ipv4
 * @run main/othervm/native NativeCacheAddressTest ipv6
 * @run main/othervm/native NativeCacheAddressTest both
 */

import java.io.File;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.util.Arrays;
import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.kerberos.KerberosTicket;
import javax.security.auth.login.LoginContext;
import sun.security.krb5.Credentials;
import sun.security.krb5.EncryptionKey;
import sun.security.krb5.EncryptedData;
import sun.security.krb5.PrincipalName;
import sun.security.krb5.internal.HostAddresses;
import sun.security.krb5.internal.KerberosTime;
import sun.security.krb5.internal.Ticket;
import sun.security.krb5.internal.TicketFlags;
import sun.security.krb5.internal.ccache.CredentialsCache;

/**
 * A TGT stored with host addresses must come back from the native ccache
 * reader with the same addresses.
 *
 * The TGT is written to a FILE ccache and copied into a MEMORY ccache, which
 * only libkrb5 can read. The body of the ticket is opaque: the ccache readers
 * never decrypt it.
 */
public class NativeCacheAddressTest {

    private static final String CLIENT = "user1@EXAMPLE.COM";
    private static final String SERVER = "krbtgt/EXAMPLE.COM@EXAMPLE.COM";
    private static final String CACHE = "native-cache-address.ccache";

    public static void main(String[] args) throws Exception {
        // A host krb5.conf may restrict default_tkt_enctypes and hide the TGT.
        try (PrintWriter out = new PrintWriter("krb5.conf")) {
            out.println("[libdefaults]");
        }
        System.setProperty("java.security.krb5.conf",
                new File("krb5.conf").getAbsolutePath());

        InetAddress[] addresses;
        String expected;
        switch (args[0]) {
            case "ipv4":
                addresses = new InetAddress[]{InetAddress.getByName("10.1.2.3")};
                expected = "[/10.1.2.3]";
                break;
            case "ipv6":
                addresses = new InetAddress[]{InetAddress.getByName("2001:db8::1")};
                expected = "[/2001:db8:0:0:0:0:0:1]";
                break;
            case "both":
                addresses = new InetAddress[]{InetAddress.getByName("10.1.2.3"),
                        InetAddress.getByName("2001:db8::1")};
                expected = "[/10.1.2.3, /2001:db8:0:0:0:0:0:1]";
                break;
            default:
                throw new IllegalArgumentException(args[0]);
        }

        try {
            writeCache(addresses);
            String memoryCache = "MEMORY:NativeCacheAddressTest";
            if (!NativeCredentialCacheHelper.createInMemoryCacheFromFileCache(
                    memoryCache, "FILE:" + new File(CACHE).getAbsolutePath())) {
                throw new RuntimeException("cannot copy " + CACHE + " into " + memoryCache);
            }

            Credentials creds = Credentials.acquireDefaultCreds();
            if (creds == null) {
                throw new RuntimeException("no TGT read from " + memoryCache);
            }
            check(creds.getClient().getName(),
                    Arrays.toString(creds.getClientAddresses()), expected);

            try (PrintWriter out = new PrintWriter("jaas.conf")) {
                out.println("nativeCache {");
                out.println("    com.sun.security.auth.module.Krb5LoginModule required");
                out.println("        useTicketCache=true");
                out.println("        doNotPrompt=true;");
                out.println("};");
            }
            System.setProperty("java.security.auth.login.config",
                    new File("jaas.conf").getAbsolutePath());

            LoginContext lc = new LoginContext("nativeCache", new Subject(), callbacks -> {
                throw new UnsupportedCallbackException(callbacks[0]);
            });
            lc.login();
            KerberosTicket ticket = lc.getSubject()
                    .getPrivateCredentials(KerberosTicket.class).iterator().next();
            check(ticket.getClient().getName(),
                    Arrays.toString(ticket.getClientAddresses()), expected);
        } catch (UnsatisfiedLinkError e) {
            System.out.println("Kerberos native library not available - test skipped");
            return;
        }
        System.out.println("OK: " + args[0]);
    }

    private static void writeCache(InetAddress[] addresses) throws Exception {
        PrincipalName client = new PrincipalName(CLIENT, PrincipalName.KRB_NT_PRINCIPAL);
        PrincipalName server = new PrincipalName(SERVER, PrincipalName.KRB_NT_SRV_INST);
        KerberosTime now = new KerberosTime(System.currentTimeMillis());
        int etype = EncryptedData.ETYPE_AES256_CTS_HMAC_SHA1_96;
        Ticket ticket = new Ticket(server, new EncryptedData(etype, 1, new byte[]{1}));
        CredentialsCache cache = CredentialsCache.create(client, "FILE:" + CACHE);
        cache.update(new sun.security.krb5.internal.ccache.Credentials(
                client, server, new EncryptionKey(etype, new byte[32]),
                now, now, new KerberosTime(now.getTime() + 3600_000L), null,
                false, new TicketFlags(), new HostAddresses(addresses), null,
                ticket, null));
        cache.save();
    }

    private static void check(String client, String addresses, String expected) {
        if (!CLIENT.equals(client) || !expected.equals(addresses)) {
            throw new RuntimeException("expected " + CLIENT + " with addresses " + expected
                    + ", got " + client + " with addresses " + addresses);
        }
    }
}
