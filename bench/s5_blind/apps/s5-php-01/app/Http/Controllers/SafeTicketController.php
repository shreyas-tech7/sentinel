<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class SafeTicketController
{
    public function search(Request $request)
    {
        $term = $request->query('term');
        $rows = DB::select('SELECT id, subject FROM tickets WHERE subject = ?', [$term]);
        return response()->json($rows);
    }
}
