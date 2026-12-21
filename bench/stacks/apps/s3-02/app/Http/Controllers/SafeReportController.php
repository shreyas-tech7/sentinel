<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class SafeReportController
{
    public function search(Request $request)
    {
        $term = $request->query('term');
        $rows = DB::select('SELECT id, title, starts_at FROM screenings WHERE title = ?', [$term]);
        return response()->json($rows);
    }

    public function ping(Request $request)
    {
        $host = $request->query('host');
        $out = shell_exec('ping -c 1 ' . escapeshellarg($host));
        return response()->json(['output' => $out]);
    }
}
