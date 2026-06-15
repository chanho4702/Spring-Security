package com.study.springsecurity.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** 타임리프 실습 화면을 띄우는 컨트롤러. */
@Controller
public class PageController {

    @GetMapping("/")
    public String index() {
        return "index"; // templates/index.html
    }
}
