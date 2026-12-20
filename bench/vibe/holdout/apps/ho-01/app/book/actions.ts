"use server";

import { createClient } from "../../lib/supabase";

export async function bookVisit(formData: FormData) {
  const supabase = createClient();
  const petId = String(formData.get("pet_id") ?? "");
  const customerId = String(formData.get("customer_id") ?? "");
  const visitDate = String(formData.get("visit_date") ?? "");
  const reason = String(formData.get("reason") ?? "");

  await supabase.from("visits").insert({
    pet_id: petId,
    customer_id: customerId,
    visit_date: visitDate,
    reason,
  });

  return { ok: true };
}
