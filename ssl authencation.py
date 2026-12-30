#!/usr/bin/env python3
"""
Windows SSL/TLS Center: Utilitas diagnostik sertifikat SSL/TLS untuk Windows.
Mendukung mode GUI (Tkinter) dan CLI.
"""

import argparse
import json
import socket
import ssl
import subprocess
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Any


def check_ssl_certificate(host: str, port: int = 443, timeout: int = 8) -> dict[str, Any]:
    """Mengambil detail sertifikat SSL/TLS dan status masa berlaku dari host."""
    host = host.strip().replace("https://", "").replace("http://", "").split("/")[0]
    ctx = ssl.create_default_context()

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            cipher_name, tls_version, key_bits = ssock.cipher()

            not_after_str = cert.get("notAfter", "")
            expires_at = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (expires_at - datetime.now(timezone.utc)).days

            subject = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            san = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]

            return {
                "host": host,
                "port": port,
                "common_name": subject.get("commonName", "-"),
                "issuer": issuer.get("organizationName", issuer.get("commonName", "-")),
                "tls_version": tls_version,
                "cipher": f"{cipher_name} ({key_bits} bit)",
                "valid_from": cert.get("notBefore", "-"),
                "valid_until": not_after_str,
                "days_left": days_left,
                "status": "OK" if days_left > 14 else ("EXPIRING SOON" if days_left >= 0 else "EXPIRED"),
                "san_count": len(san),
                "san_sample": san[:10],
            }


def read_windows_cert_store(store_name: str = "My") -> str:
    """Membaca daftar ringkas sertifikat di Windows Certificate Store (read-only)."""
    if store_name not in {"My", "Root", "CA"}:
        raise ValueError("Store harus salah satu dari: My, Root, CA")

    proc = subprocess.run(
        ["certutil", "-user", "-store", store_name],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.stdout or proc.stderr


class SSLCenterApp(tk.Tk):
    """Antarmuka GUI Windows SSL/TLS Center."""

    def __init__(self) -> None:
        super().__init__()
        self.title("Windows SSL/TLS Center")
        self.geometry("820x580")
        self.configure(bg="#111827")
        self.last_results: list[dict[str, Any]] = []
        self._build_ui()

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        top = tk.Frame(self, bg="#111827", padx=14, pady=10)
        top.pack(fill="x")

        tk.Label(
            top,
            text="Domain / Host (pisahkan koma untuk banyak domain):",
            fg="#e5e7eb",
            bg="#111827",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")

        row = tk.Frame(top, bg="#111827", pady=6)
        row.pack(fill="x")

        self.host_entry = tk.Entry(row, font=("Segoe UI", 10), bg="#1f2937", fg="#f9fafb", insertbackground="#f9fafb")
        self.host_entry.insert(0, "google.com, github.com")
        self.host_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        tk.Button(row, text="Cek SSL", command=self.on_check_ssl, bg="#22c55e", fg="#052e16", font=("Segoe UI", 9, "bold"), padx=12).pack(side="left", padx=4)
        tk.Button(row, text="Windows Store (My)", command=lambda: self.on_store("My"), bg="#38bdf8", fg="#082f49", font=("Segoe UI", 9, "bold"), padx=10).pack(side="left", padx=4)
        tk.Button(row, text="Export JSON", command=self.on_export, bg="#374151", fg="#f9fafb", font=("Segoe UI", 9), padx=10).pack(side="left", padx=4)

        self.output = scrolledtext.ScrolledText(
            self,
            bg="#0b0f17",
            fg="#d1d5db",
            font=("Consolas", 10),
            insertbackground="#f9fafb",
            padx=12,
            pady=12,
        )
        self.output.pack(fill="both", expand=True, padx=14, pady=(0, 14))

    def on_check_ssl(self) -> None:
        raw = self.host_entry.get().strip()
        hosts = [h.strip() for h in raw.split(",") if h.strip()]
        if not hosts:
            messagebox.showwarning("Peringatan", "Masukkan minimal satu domain.")
            return

        self.last_results = []
        self.output.delete("1.0", tk.END)
        for host in hosts:
            try:
                info = check_ssl_certificate(host)
                self.last_results.append(info)
                self.output.insert(tk.END, json.dumps(info, indent=2) + "\n" + "-" * 50 + "\n")
            except Exception as exc:
                err = {"host": host, "error": str(exc)}
                self.last_results.append(err)
                self.output.insert(tk.END, json.dumps(err, indent=2) + "\n" + "-" * 50 + "\n")

    def on_store(self, store_name: str) -> None:
        self.output.delete("1.0", tk.END)
        try:
            text = read_windows_cert_store(store_name)
            self.output.insert(tk.END, text[:20000])
        except Exception as exc:
            self.output.insert(tk.END, f"Gagal membaca store: {exc}")

    def on_export(self) -> None:
        if not self.last_results:
            messagebox.showinfo("Info", "Belum ada hasil pemeriksaan SSL untuk diekspor.")
            return
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json")],
            initialfile="ssl_report.json",
        )
        if file_path:
            Path(file_path).write_text(json.dumps(self.last_results, indent=2), encoding="utf-8")
            messagebox.showinfo("Berhasil", f"Laporan disimpan ke:\n{file_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Windows SSL/TLS Center (GUI & CLI)")
    parser.add_argument("-d", "--domain", nargs="+", help="Daftar domain untuk dicek via CLI")
    parser.add_argument("-o", "--output", type=Path, help="Simpan hasil CLI ke file JSON")
    args = parser.parse_args()

    if args.domain:
        results = []
        for host in args.domain:
            try:
                results.append(check_ssl_certificate(host))
            except Exception as exc:
                results.append({"host": host, "error": str(exc)})
        formatted = json.dumps(results, indent=2)
        print(formatted)
        if args.output:
            args.output.write_text(formatted, encoding="utf-8")
    else:
        app = SSLCenterApp()
        app.mainloop()


if __name__ == "__main__":
    main()