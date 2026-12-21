<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class SafeCrateController
{
    public function lookup(Request $request)
    {
        $code = $request->query('code');
        $rows = DB::select('SELECT id, label FROM crates WHERE code = ?', [$code]);
        return response()->json($rows);
    }
}
