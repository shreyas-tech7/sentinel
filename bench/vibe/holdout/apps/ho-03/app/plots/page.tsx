import { createClient } from "@/lib/supabase";
import { redirect } from "next/navigation";

export default async function PlotsPage() {
  const supabase = await createClient();
  const { data } = await supabase.auth.getSession();
  if (!data.session) redirect("/login");

  const { data: plots } = await supabase
    .from("plots")
    .select("id, name, notes")
    .order("name");

  return (
    <main>
      <h1>Community garden plots</h1>
      <ul>
        {(plots ?? []).map((plot) => (
          <li key={plot.id}>
            {plot.name} — {plot.notes}
          </li>
        ))}
      </ul>
    </main>
  );
}
