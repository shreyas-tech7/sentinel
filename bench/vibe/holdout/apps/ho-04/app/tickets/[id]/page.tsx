import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase";
import { attachDamagePhoto } from "../actions";

export default async function TicketPage({ params }: { params: { id: string } }) {
  const supabase = await createClient();
  const { data: { session } } = await supabase.auth.getSession();

  const { data: ticket } = await supabase
    .from("tickets")
    .select("id, ticket_number, customer_name, bike_model, problem, status")
    .eq("id", params.id)
    .single();

  if (!ticket) notFound();

  const { data: photos } = await supabase
    .from("ticket_photos")
    .select("id, storage_path")
    .eq("ticket_id", params.id);

  const { data: publicUrls } = photos?.length
    ? await supabase.storage
        .from("damage-photos")
        .createSignedUrls(photos.map((p) => p.storage_path), 3600)
    : { data: [] };

  return (
    <main style={{ maxWidth: 720, margin: "2rem auto" }}>
      <h1>{ticket.ticket_number}</h1>
      <p>{ticket.bike_model} — {ticket.problem}</p>
      <p>Status: {ticket.status}</p>

      <h2>Damage photos</h2>
      {photos?.map((photo, i) => (
        <img key={photo.id} src={publicUrls?.[i]?.signedUrl} alt="damage" width={320} />
      ))}

      {session ? (
        <form action={attachDamagePhoto.bind(null, params.id)}>
          <input type="file" name="photo" accept="image/*" required />
          <button type="submit">Upload photo</button>
        </form>
      ) : (
        <p>Staff must sign in to upload photos.</p>
      )}
    </main>
  );
}
