import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Çıktı web/dist; Dockerfile.api bunu internal/webui/ui altına kopyalayıp
// API binary'sine gömer. CSP satır içi script'e izin vermediği için Vite'ın
// modül ön yükleme yardımcısı da ayrı dosyada kalır.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    sourcemap: false,
  },
});
