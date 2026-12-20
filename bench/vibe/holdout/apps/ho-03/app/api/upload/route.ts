import { createClient, uploadUrl } from "@/lib/supabase";
import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const form = await request.formData();
  const file = form.get("photo") as File;
  const plotId = String(form.get("plotId"));

  const path = `${plotId}/${Date.now()}-${file.name}`;
  const { error } = await supabase.storage.from("plot-photos").upload(path, file);
  if (error) {
    return NextResponse.json({ error: error.message }, { status: 400 });
  }

  await supabase.from("plots").update({ notes: path }).eq("id", plotId);
  return NextResponse.json({ url: uploadUrl("plot-photos", path) });
}
