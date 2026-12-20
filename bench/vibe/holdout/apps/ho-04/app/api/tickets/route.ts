import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const ticketNumber = searchParams.get("number") || "";
  const supabase = await createClient();

  const { data, error } = await supabase
    .from("tickets")
    .select("id, ticket_number, bike_model, problem, status, customer_name")
    .eq("ticket_number", ticketNumber)
    .single();

  if (error || !data) {
    return NextResponse.json({ error: "ticket not found" }, { status: 404 });
  }

  return NextResponse.json({ ticket: data });
}

export async function POST(request: Request) {
  const body = await request.json();
  const supabase = await createClient();

  const { data, error } = await supabase
    .from("tickets")
    .insert(body)
    .select("id, ticket_number")
    .single();

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 400 });
  }

  return NextResponse.json({ ticket: data }, { status: 201 });
}
