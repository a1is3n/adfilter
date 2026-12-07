import { useState } from "react";
import { api, type Person } from "./api";
import { errText } from "./ui";

// RevealUser RADIUS kişisinin tam kullanıcı adını (T.C. kimlik no) açar.
// Yalnızca logs yetkisiyle çalışır; her açma audit log'a yazılır.
export function RevealUser({ person }: { person: number }) {
  const [full, setFull] = useState<string>();
  const [err, setErr] = useState("");
  if (full) return <span className="font-mono">{full}</span>;
  return (
    <>
      <button
        type="button"
        className="text-xs text-sky-700 hover:underline dark:text-sky-400"
        title="Tam kullanıcı adını göster (denetim kaydına yazılır)"
        onClick={async (e) => {
          e.stopPropagation();
          try {
            setFull((await api.get<Person>(`/api/v1/people/${person}`)).username);
          } catch (x) {
            setErr(errText(x));
          }
        }}
      >
        Göster
      </button>
      {err && <span className="ml-2 text-xs text-red-600">{err}</span>}
    </>
  );
}
