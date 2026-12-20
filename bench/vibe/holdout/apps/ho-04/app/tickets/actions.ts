"use server";

import { revalidatePath } from "next/cache";
import { createClient, ticketNumber } from "@/lib/supabase";

export async function createTicket(formData: FormData) {
  const supabase = await createClient();
  const customerName = String(formData.get("customer_name") || "");
  const bikeModel = String(formData.get("bike_model") || "");
  const problem = String(formData.get("problem") || "");

  const { data, error } = await supabase
    .from("tickets")
    .insert({
      ticket_number: ticketNumber(),
      customer_name: customerName,
      bike_model: bikeModel,
      problem: problem,
      status: "received",
    })
    .select("id, ticket_number")
    .single();

  if (error) throw new Error(error.message);
  revalidatePath("/tickets");
  return data;
}

export async function updateTicketStatus(formData: FormData) {
  const supabase = await createClient();
  const ticketId = String(formData.get("ticket_id") || "");
  const status = String(formData.get("status") || "received");

  const { error } = await supabase
    .from("tickets")
    .update({ status })
    .eq("id", ticketId);

  if (error) throw new Error(error.message);
  revalidatePath("/tickets");
}

export async function attachDamagePhoto(ticketId: string, formData: FormData) {
  const supabase = await createClient();
  const file = formData.get("photo") as File | null;
  if (!file) throw new Error("photo required");

  const path = `tickets/${ticketId}/${Date.now()}-${file.name}`;
  const { error: uploadError } = await supabase.storage
    .from("damage-photos")
    .upload(path, file);

  if (uploadError) throw new Error(uploadError.message);

  const { error } = await supabase.from("ticket_photos").insert({
    ticket_id: ticketId,
    storage_path: path,
  });

  if (error) throw new Error(error.message);
  revalidatePath(`/tickets/${ticketId}`);
}
