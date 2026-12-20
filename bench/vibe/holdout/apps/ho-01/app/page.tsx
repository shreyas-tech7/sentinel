import Link from "next/link";
import { createClient } from "../lib/supabase";

export default async function Home() {
  const supabase = createClient();
  const { data: pets } = await supabase
    .from("pets")
    .select("id, name, species")
    .order("created_at", { ascending: false });

  return (
    <main>
      <h1>Clinic pets</h1>
      <Link href="/book">Book a visit</Link>
      <ul>
        {(pets ?? []).map((pet) => (
          <li key={pet.id}>
            {pet.name} ({pet.species})
          </li>
        ))}
      </ul>
    </main>
  );
}
