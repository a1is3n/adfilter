import { useEffect, useState } from "react";

// Küçük istemci yönlendiricisi (History API). Sunucu /api dışındaki tüm
// yolları index.html'e düşürür.

export function navigate(to: string) {
  if (to === location.pathname + location.search) return;
  history.pushState(null, "", to);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

// useLocation konumdan okunan değeri izler; değer değişince yeniden çizer.
function useLocation(read: () => string): string {
  const [value, setValue] = useState(read);
  useEffect(() => {
    const on = () => setValue(read());
    window.addEventListener("popstate", on);
    return () => window.removeEventListener("popstate", on);
  }, [read]);
  return value;
}

const readPath = () => location.pathname;
const readSearch = () => location.search;

export function usePath(): string {
  return useLocation(readPath);
}

// useQuery sorgu dizgesini izler: yalnızca ?a=b değişse de (yol aynı)
// bileşen yeniden çizilir.
export function useQuery(): URLSearchParams {
  return new URLSearchParams(useLocation(readSearch));
}
