import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "IPsecGuard AI — VPN Protocol Analyzer & Security Assessment",
  description:
    "AI-Powered IPsec VPN Protocol Analyzer, Encrypted Traffic Classifier, and NIST SP 800-77 / RFC 8221 / RFC 9395 Security Assessment Dashboard",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#060a13] text-slate-100 antialiased selection:bg-cyan-500/30 selection:text-cyan-200">
        {children}
      </body>
    </html>
  );
}
