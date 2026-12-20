import { createClient } from "@/lib/supabase";
import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const body = await request.json();
  const { plotId, date, userId } = body;

  const { data, error } = await supabase
    .from("reservations")
    .insert({
      plot_id: plotId,
      user_id: userId,
      reserved_for: date,
    })
    .select()
    .single();

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 400 });
  }
  return NextResponse.json({ reservation: data });
}
