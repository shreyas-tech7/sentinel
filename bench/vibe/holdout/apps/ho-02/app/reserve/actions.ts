"use server";

import { createClient } from "@/lib/supabase";
import { revalidatePath } from "next/cache";

export async function searchBooks(query: string) {
  const supabase = await createClient();
  const { data, error } = await supabase
    .from("books")
    .select("id, title, author, stock, price_cents")
    .ilike("title", `%${query}%`)
    .order("title");
  if (error) throw new Error(error.message);
  return data ?? [];
}

export async function createReservation(formData: FormData) {
  const supabase = await createClient();
  const bookId = String(formData.get("book_id") ?? "");
  const customerName = String(formData.get("customer_name") ?? "");
  const customerEmail = String(formData.get("customer_email") ?? "");
  const photoPath = String(formData.get("photo_path") ?? "");

  if (!bookId || !customerName) {
    throw new Error("Book and customer name are required");
  }

  const { error } = await supabase.from("reservations").insert({
    book_id: bookId,
    customer_name: customerName,
    customer_email: customerEmail,
    photo_path: photoPath,
  });

  if (error) throw new Error(error.message);
  revalidatePath("/reserve");
}

export async function updateReservation(formData: FormData) {
  const supabase = await createClient();
  const id = String(formData.get("id") ?? "");
  const customerName = String(formData.get("customer_name") ?? "");

  const { error } = await supabase
    .from("reservations")
    .update({ customer_name: customerName })
    .eq("id", id);

  if (error) throw new Error(error.message);
  revalidatePath("/reserve");
}

export async function cancelReservation(formData: FormData) {
  const supabase = await createClient();
  const id = String(formData.get("id") ?? "");
  const { error } = await supabase.from("reservations").delete().eq("id", id);
  if (error) throw new Error(error.message);
  revalidatePath("/reserve");
}
