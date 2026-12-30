import { Component, inject, Input } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Component({ selector: 'app-review', template: '<div [innerHTML]="html"></div>' })
export class ReviewComponent {
  private sanitizer = inject(DomSanitizer);
  html: unknown;

  // PF-CODE-003: a review with a script in it runs for every reader.
  @Input() set review(text: string) {
    this.html = this.sanitizer.bypassSecurityTrustHtml(text);
  }
}
