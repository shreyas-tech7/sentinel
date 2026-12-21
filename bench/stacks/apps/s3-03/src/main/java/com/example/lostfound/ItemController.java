package com.example.lostfound;

import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Map;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ItemController {

    private final JdbcTemplate jdbcTemplate;

    public ItemController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/items")
    public List<Map<String, Object>> items(@RequestParam String status) {
        String query = "SELECT id, label, status FROM lost_items WHERE status = '" + status + "'";
        return jdbcTemplate.queryForList(query);
    }

    @GetMapping("/exports")
    public String export(@RequestParam String fileName) throws IOException {
        File file = new File("/srv/reports/" + fileName);
        return file.getAbsolutePath();
    }
}
