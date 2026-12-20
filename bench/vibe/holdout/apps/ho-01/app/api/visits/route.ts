import { NextResponse } from "next/server";
import { createClient } from "../../../lib/supabase";

export async function GET() {
  const supabase = createClient();
  const { data } = await supabase.auth.getSession();
  if (!data.session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { data: visits } = await supabase
    .from("visits")
    .select("id, pet_id, visit_date, reason")
    .order("visit_date", { ascending: false });

  return NextResponse.json({ visits: visits ?? [] });
}

export async function POST(request: Request) {
  const body = await request.json();
  const supabase = createClient();
  const { error } = await supabase.from("visits").insert(body);
  if (error) {
    return NextResponse.json({ error: error.message }, { status: 400 });
  }
  return NextResponse.json({ ok: true });
}
