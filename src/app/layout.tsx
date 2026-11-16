import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "臨時信箱接碼",
  description: "即時接收臨時郵箱驗證碼，支援 PixVerse 驗證碼識別和一鍵複製",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="zh-CN">
      <body>{children}</body>
    </html>
  );
}
