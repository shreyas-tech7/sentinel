import { createClient } from '@supabase/supabase-js'

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL!
const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? 'FAKE-anon-key-0003'

export const supabase = createClient(supabaseUrl, anonKey)
